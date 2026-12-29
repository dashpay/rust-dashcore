"""Unit tests for the quorum masternode scenarios: the script's result, the node's part in it and the metrics.

    python3 -m unittest discover -s node-bench/tests
"""

import argparse
import ast
import contextlib
import copy
import importlib.util
import json
import os
import pathlib
import subprocess
import sys
import tempfile
import types
import unittest
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from nodebench import cli, compare, mnnet, pair, results  # noqa: E402
from nodebench.scenarios import load_all  # noqa: E402

NODE = "ab" * 32
HEADLINES = {"dkg": "dkg_round_s", "recsig": "recsig_ms", "islock": "islock_ms", "chainlock": "chainlock_ms"}
REPS = {"dkg": 10, "recsig": 200, "islock": 200, "chainlock": 50}


def quorum(n=1):
    return {"type": "llmq_test", "hash": f"{n:064x}",
            "members": {NODE: True} | {f"{m:064x}": True for m in range(1, mnnet.QUORUM_SIZE)}}


def result(measure="recsig", samples=(12.5, 11.0, 14.0)):
    doc = {"measure": measure, "node": NODE, "samples": list(samples), "quorums": [quorum(1), quorum(2)]}
    if measure == "dkg":
        phases = {p: {"wall_ms": 100.0 + i, "cpu_ms": 10.0 + i, "polls": 5} for i, p in enumerate(mnnet.PHASES)}
        doc |= {"samples": [{"round_s": 3.0 + n, "phases": copy.deepcopy(phases)} for n in range(3)],
                "quorums": [quorum(n) for n in range(3)], "status_poll_cpu_ms": 1.5}
    return doc


class ParseResult(unittest.TestCase):
    def parse(self, doc, measure="recsig", reps=3):
        return mnnet.parse_result(json.dumps(doc), measure, reps)

    def refused(self, message, doc, *args):
        with self.assertRaisesRegex(mnnet.RunFailed, message):
            self.parse(doc, *args)

    def test_good(self):
        self.assertEqual(self.parse(result())["samples"], [12.5, 11.0, 14.0])
        self.assertEqual(len(self.parse(result("dkg"), "dkg")["samples"]), 3)

    def test_malformed(self):
        for text in ("", "{", "[]", "null", "{}", '{"measure": "recsig"}'):
            with self.subTest(text), self.assertRaisesRegex(mnnet.RunFailed, "malformed"):
                mnnet.parse_result(text, "recsig", 3)
        for key in ("node", "samples", "quorums"):
            doc = result()
            del doc[key]
            self.refused("malformed", doc)
        doc = result("dkg")
        del doc["samples"][1]["phases"]["commit"]
        self.refused("malformed", doc, "dkg")

    def test_other_measurement(self):
        self.refused("measured recsig, not islock", result(), "islock")

    def test_every_sample_is_needed(self):
        self.refused("2 samples, not 3", result(samples=[1.0, 2.0]))
        self.refused("4 samples, not 3", result(samples=[1.0] * 4))

    def test_sample_is_a_duration(self):
        for bad in (None, 0, -1.0, "12", True, float("nan"), float("inf")):
            with self.subTest(bad):
                self.refused("not a duration", result(samples=[1.0, bad, 2.0]))
        doc = result("dkg")
        doc["samples"][2]["phases"]["justify"]["cpu_ms"] = None
        self.refused("CPU time of the justify phase", doc, "dkg")

    def test_node_took_part(self):
        for measure in ("recsig", "dkg"):
            doc = result(measure)
            doc["quorums"][1]["members"][NODE] = False
            self.refused("not a valid member", doc, measure)
            del doc["quorums"][1]["members"][NODE]
            self.refused("4 members", doc, measure)
            doc["quorums"][1]["members"]["cd" * 32] = True
            self.refused("not a member", doc, measure)
        self.refused("no quorum", result() | {"quorums": []})

    def test_one_quorum_per_round(self):
        doc = result("dkg")
        doc["quorums"][2] = doc["quorums"][1]
        self.refused("did not give 3 quorums", doc, "dkg")


class Setup(unittest.TestCase):
    def test_versions(self):
        def impl(name, version):
            return types.SimpleNamespace(name=name, version=lambda: version)

        for bad in ("Dash Core version v23.1.8", "", None):
            with self.subTest(bad), self.assertRaisesRegex(SystemExit, "v24 or later"):
                mnnet.check_impl(impl("dashd", bad))
        mnnet.check_impl(impl("dashd", "Dash Core version v24.0.7"))
        mnnet.check_impl(impl("rust", "rdashd v0.47.0"))

    def test_wrapper(self):
        with tempfile.TemporaryDirectory() as d:
            daemon = os.path.join(d, "a daemon")
            with open(daemon, "w") as f:
                f.write('#!/bin/sh\nprintf "%s|" "$$" "$@"\n')
            os.chmod(daemon, 0o755)
            node = mnnet.wrapper(os.path.join(d, "node"), daemon, None, None)
            proc = subprocess.Popen([node, "-a=b c", "-d"], stdout=subprocess.PIPE, text=True)
            out, _ = proc.communicate(timeout=30)
            self.assertEqual(out, f"{proc.pid}|-a=b c|-d|")  # the same process, so its PID is the node's

    def test_failed_script(self):
        with tempfile.TemporaryDirectory() as d:
            log = os.path.join(d, "framework.log")
            with open(log, "w") as f:
                f.write("no isdlock for 12ab after 60 s\n")
            for code in (1, 0):  # 0: it ended without a result
                ended = types.SimpleNamespace(poll=lambda c=code: c, returncode=code, stdin=mock.Mock())
                script = mnnet.Script(ended, d, log)
                with self.assertRaisesRegex(mnnet.RunFailed, "failed in the set-up(.|\n)*no isdlock for 12ab"):
                    script.ready()
                with self.assertRaisesRegex(mnnet.RunFailed, "no isdlock for 12ab"):
                    script.measure(3)

    def test_constants_match_the_script(self):
        with open(mnnet.SCRIPT) as f:
            constants = {}
            for node in ast.parse(f.read()).body:
                if isinstance(node, ast.Assign) and isinstance(node.targets[0], ast.Name):
                    with contextlib.suppress(ValueError):
                        constants[node.targets[0].id] = ast.literal_eval(node.value)
        self.assertEqual((constants["MASTERNODES"], constants["THRESHOLD"], constants["PHASES"]),
                         (mnnet.QUORUM_SIZE, mnnet.QUORUM_THRESHOLD, mnnet.PHASES))
        self.assertGreater(mnnet.SAMPLE_TIMEOUT, constants["SAMPLE_TIMEOUT"])


@contextlib.contextmanager
def network(run_dir, files=(), reap=None, cgroup=None, spawned=None, **patches):
    """mnnet.script with everything it starts replaced; `files` are what the script leaves in `run_dir`."""
    proc = types.SimpleNamespace(poll=lambda: None, stdin=mock.Mock())

    def spawn(cmd, _cpu_slice, **popen_kw):
        if spawned is not None:
            spawned.update(popen_kw, cmd=cmd)
        for name, text in files:
            pathlib.Path(run_dir, name).write_text(text)
        return proc, None

    ctx = types.SimpleNamespace(run_dir=run_dir, node_slice=None, aux_slice=None, args=argparse.Namespace(reps=1),
                                impl=types.SimpleNamespace(daemon="/bin/true"),
                                result=results.Result("mn-dkg-regtest", {"impl": "dashd"}, {}, {}))
    controller = types.SimpleNamespace(describe=dict, daemon="bin/dashd")
    with (mock.patch.multiple(mnnet, func_compat=lambda: types.SimpleNamespace(pylib=lambda lib: lib), spawn=spawn,
                              framework=lambda _fc, d, _controller: pathlib.Path(d, "tree"), reap_group=reap or mock.Mock(),
                              **patches),
          mock.patch.object(mnnet.coinjoin, "controller_impl", return_value=controller),
          mock.patch.object(mnnet.paths, "data_dir", return_value=os.path.join(run_dir, "lib")),
          mock.patch.object(mnnet.limits, "create_for", return_value=cgroup),
          mnnet.script(ctx, "dkg", mnnet.NodeConfig()) as script):
        yield script


class RunDirectory(unittest.TestCase):
    def test_credentials_are_not_kept(self):
        good = '{"rpcpassword": "secret"}'
        interrupt = mock.Mock(side_effect=KeyboardInterrupt)
        for name, text, reap, error in ((mnnet.READY, good, None, None),
                                        (mnnet.READY, good, interrupt, KeyboardInterrupt),
                                        (mnnet.READY, '{"rpcpass', None, ValueError),
                                        (mnnet.READY + ".tmp", good, interrupt, KeyboardInterrupt)):
            with self.subTest(name=name, text=text, error=error), tempfile.TemporaryDirectory() as d:
                expected = self.assertRaises(error) if error else contextlib.nullcontext()
                with expected, network(d, [(name, text)], reap) as script:
                    if name == mnnet.READY:
                        self.assertEqual(script.ready(), {"rpcpassword": "secret"})
                        self.assertNotIn(name, os.listdir(d))
                self.assertNotIn(name, os.listdir(d))

    def test_paths_are_absolute(self):
        with tempfile.TemporaryDirectory(dir=".") as d:
            spawned, relative = {}, os.path.relpath(d)
            with network(relative, spawned=spawned):
                pass
            absolute = os.path.abspath(d)
            self.assertEqual(spawned["cwd"], absolute)
            self.assertEqual(spawned["env"]["RDASHD"], os.path.join(absolute, "node-under-test"))
            self.assertEqual(spawned["env"]["DASHD"], os.path.realpath("bin/dashd"))
            self.assertIn(f"--exchange={absolute}", spawned["cmd"])
            self.assertIn(f"--tmpdir={absolute}/network-datadir", spawned["cmd"])
            self.assertIn(f"--configfile={absolute}/tree/src/test/config.ini", spawned["cmd"])
            self.assertTrue(all(map(os.path.isabs, spawned["env"]["PYTHONPATH"].split(os.pathsep))))

    def test_framework_takes_the_controllers_programs(self):
        fc = types.SimpleNamespace(PINS={mnnet.PIN: types.SimpleNamespace(tag="v24.0.7")}, HERE=pathlib.Path("/fc"))
        fc.build = lambda *_args, **_options: fc.release_bin("24.0.7")
        with mock.patch.object(mnnet, "core_repo"), mock.patch.object(mnnet.subprocess, "run"):
            self.assertEqual(mnnet.framework(fc, "/run", "/other/bin/dashd"), pathlib.Path("/other/bin"))

    def test_cgroup_goes_when_the_set_up_fails(self):
        cgroup = mock.Mock()
        failed = mock.Mock(side_effect=OSError("no space"))
        with (tempfile.TemporaryDirectory() as d, self.assertRaisesRegex(OSError, "no space"),
              network(d, cgroup=cgroup, wrapper=failed)):
            pass
        cgroup.remove.assert_called_once_with()

    def test_node_under_test_is_the_daemon(self):
        me = os.path.realpath(sys.executable)
        mnnet.check_node({"pid": os.getpid()}, sys.executable)
        with self.assertRaisesRegex(mnnet.RunFailed, f"runs {me}, not"):
            mnnet.check_node({"pid": os.getpid()}, "/bin/sh")


def load_script():
    """The script, with stand-ins for the framework it runs in."""
    names = {"messages": ("CInv", "msg_generic", "msg_getdata"), "p2p": ("P2PInterface",),
             "test_framework": ("DashTestFramework",), "util": ("get_auth_cookie", "p2p_port", "rpc_port")}
    stubs = {"test_framework": types.ModuleType("test_framework")}
    for module, members in names.items():
        stub = stubs[f"test_framework.{module}"] = types.ModuleType(module)
        for member in members:
            setattr(stub, member, type(member, (), {}))
    spec = importlib.util.spec_from_file_location("masternode_timings", mnnet.SCRIPT)
    module = importlib.util.module_from_spec(spec)
    with mock.patch.dict(sys.modules, stubs):
        spec.loader.exec_module(module)
    return module


class PhaseDone(unittest.TestCase):
    def test_trouble(self):
        script = load_script()
        timings = object.__new__(script.MasternodeTimings)
        good = {"quorumHash": "aa", "phase": 3} | dict.fromkeys(script.TROUBLE, 0)

        def done(session):
            status = {"session": [{"llmqType": "llmq_test", "status": session}]}
            return timings.phase_done(status, 3, "aa", {"llmq_test"})

        self.assertTrue(done(good))
        self.assertFalse(done(good | {"phase": 2}))
        self.assertFalse(done(good | {"quorumHash": "bb"}))
        for key in ("aborted", "badMembers", "weComplain", "sentComplaint", "receivedComplaints", "sentJustification",
                    "receivedJustifications"):
            with self.subTest(key), self.assertRaisesRegex(RuntimeError, "went wrong"):
                done(good | {key: 1})


class Scenarios(unittest.TestCase):
    def test_registration(self):
        registry = load_all()
        for measure, headline in HEADLINES.items():
            sc = registry[f"mn-{measure}-regtest"]
            self.assertIsNone(sc.pending)
            self.assertEqual(sc.defaults["reps"], REPS[measure])
            self.assertEqual(compare.required_metrics(sc.name, {}), {headline})
        args = cli.build_parser().parse_args(["pair", "mn-recsig-regtest", "--reps", "20"])
        self.assertEqual(cli.selected_scenarios(args), ["mn-recsig-regtest"])
        self.assertIn("--reps 20", " ".join(pair.forward_args(args, False)))

    def test_metrics(self):
        for measure, headline in HEADLINES.items():
            with self.subTest(measure):
                sc = load_all()[f"mn-{measure}-regtest"]
                res = results.Result(sc.name, {"impl": "dashd"}, {}, {})
                ctx = types.SimpleNamespace(result=res, log=lambda _m: None, args=argparse.Namespace(reps=3))
                with mock.patch.object(mnnet, "run", return_value=result(measure)) as run:
                    sc.run(ctx)
                run.assert_called_once_with(ctx, measure)
                metrics = res.doc["metrics"]
                self.assertEqual(set(metrics), set(sc.metrics))
                self.assertEqual({n for n, m in metrics.items() if m["gate"]}, {headline})
                self.assertFalse(any(m["target_2x"] for m in metrics.values()))
                self.assertEqual(metrics[headline]["value"], 4.0 if measure == "dkg" else 12.5)
                self.assertEqual({n: m["definition"] for n, m in metrics.items()}, sc.metrics)


if __name__ == "__main__":
    unittest.main()
