import contextlib
import io
import ipaddress
import json
import shlex
import subprocess
import tempfile
import unittest
from pathlib import Path
import sys
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parent))
import chaos
import gen


def state(rust=()):
    slots = {s: "rust" if s in rust else "dashd"
             for s in ["node0", *(f"reg{i}" for i in range(20)), *(f"evo{i}" for i in range(12))]}
    hashes = {"git_head": "a" * 40, "mixnet-watch": "b" * 64, "mixnet-judge": "c" * 64}
    return gen.state_for(gen.network("11.1.2.0/24"), slots, "test", Path("/devnet-unit/run"),
                         "a" * 32, harness=hashes, workload=True)


class ChaosTests(unittest.TestCase):
    def test_schedule(self):
        for seed in (0, 6, -123):
            rows = chaos.schedule(seed, 576)
            self.assertEqual(rows, chaos.schedule(seed, 576))
            for i in range(0, len(rows), 6):
                self.assertEqual({r.action for r in rows[i:i+6]}, set(chaos.ACTIONS))
            self.assertTrue(all(r.block <= 48 for r in rows[:6]))
            self.assertTrue(all(r.slot != r.partner and r.offset in (-60, 60) for r in rows))
            self.assertEqual(chaos.schedule(seed, 10), [r for r in rows if r.block <= 10])
        self.assertNotEqual(chaos.schedule(6, 48), chaos.schedule(7, 48))

    def test_rolling_stays_not_run_with_its_reason(self):
        fault = next(f for f in chaos.schedule(1, 48) if f.action == "rolling")
        rust = state(rust=("reg0", "evo0"))
        for st, reason in ((state(), chaos.ROLLING), (rust, chaos.ROLLING_SWAP)):
            with self.subTest(reason=reason), contextlib.redirect_stdout(io.StringIO()) as out, \
                    patch("subprocess.run", side_effect=AssertionError("rolling spawned a process")):
                executor = chaos.Executor(st, fault, dry=True)
                self.assertIsNone(executor.prepare())
                self.assertEqual(executor.execute(), {"NotRun": reason})
                self.assertEqual(chaos.rolling_reason(st), reason)
                self.assertEqual(out.getvalue(), "")
        self.assertIn("binding", chaos.ROLLING_SWAP)

    def test_rust_slot_rpc_uses_rdash_cli(self):
        st = state(rust=("reg3",))
        for slot, cli in (("reg3", "rdash-cli"), ("reg4", "dash-cli")):
            executor = chaos.Executor(st, chaos.Fault(1, "partition", slot, "reg5", 60), dry=True)
            with self.subTest(slot=slot), contextlib.redirect_stdout(io.StringIO()) as out:
                executor.prepare()
            self.assertEqual(shlex.split(out.getvalue())[:4], ["docker", "exec", f"{st['project']}-{slot}", cli])
            with contextlib.redirect_stdout(io.StringIO()) as out:
                executor.partition()
            probes = [shlex.split(line) for line in out.getvalue().splitlines() if line.endswith(" getblockcount")]
            self.assertEqual(len(probes), 1)
            self.assertEqual(probes[0][:4], ["docker", "exec", f"{st['project']}-harness", cli])
            self.assertIn(f"-rpcconnect={st['slots'][slot]}", probes[0])

    def test_a_lost_answer_is_asked_for_again(self):
        executor = chaos.Executor(state(), chaos.Fault(1, "kill", "reg3", "reg4", 60))
        with patch.object(executor, "command", side_effect=["", "", "[]"]) as command:
            self.assertEqual(executor.peers("reg3"), {})
        self.assertEqual(command.call_count, 3)
        with patch.object(executor, "command", return_value="") as command:
            executor.connect("reg3", "reg4")
        command.assert_called_once()

    def test_headroom_timeout_is_no_headroom(self):
        st = {"slots": {"reg3": "11.253.247.13", "reg4": "11.253.247.14"}, "run_dir": "/nonexistent",
              "project": "p", "workload": True}
        executor = chaos.Executor(st, chaos.Fault(7, "kill", "reg3", "reg4", 60))

        def expire(probe, description, timeout):
            raise ValueError(f"timeout waiting for {description}: ")

        with patch.object(executor, "scoped"), patch.object(chaos.life, "eventually", expire):
            with self.assertRaises(chaos.NoHeadroom):
                executor.prepare()

    def test_dry_run(self):
        st = state()
        p = st["project"]
        d = st["run_dir"]
        net = st["network"]
        with patch("subprocess.run", side_effect=AssertionError("dry run spawned a process")):
            for fault in chaos.schedule(1, 48):
                with self.subTest(fault=fault.action), contextlib.redirect_stdout(io.StringIO()) as out:
                    executor = chaos.Executor(st, fault, dry=True)
                    setup = executor.prepare()
                    checks = executor.execute()
                    lines = out.getvalue().splitlines()
                    if fault.action == "rolling":
                        self.assertIsNone(setup)
                        self.assertEqual(checks, {"NotRun": chaos.ROLLING})
                        self.assertEqual(lines, [])
                        continue
                    slot = fault.slot
                    slot_name = f"{p}-{slot}"
                    if fault.action == "kill":
                        self.assertIsNone(setup)
                        self.assertEqual(lines, [
                            "observe 1 links for up to 600s (peers_before)",
                            f"docker kill {slot_name}",
                            f"docker start {slot_name}",
                            "install permanent neighbour entries in every run container (restarted)",
                            "observe 1 links for up to 600s (peers_recovered)",
                        ])
                    elif fault.action == "isolate":
                        self.assertIsNone(setup)
                        probe = shlex.join(["docker", "exec", slot_name, "timeout", "10", "bash", "-c",
                                            'exec 3<>"/dev/tcp/$1/$2"', "bash", st["slots"]["node0"], str(gen.P2P)])
                        self.assertEqual(lines, [
                            "observe 1 links for up to 600s (peers_before)",
                            f"docker network disconnect {net} {slot_name}",
                            probe,
                            f"docker network connect --ip {st['slots'][slot]} {net} {slot_name}",
                            "install permanent neighbour entries in every run container (reconnected)",
                            "observe 1 links for up to 600s (peers_recovered)",
                        ])
                    elif fault.action == "skew":
                        self.assertIsNone(setup)
                        env_json = json.dumps({"LD_PRELOAD": chaos.LIB, "FAKETIME": f"{fault.offset:+}s",
                                               "FAKETIME_DONT_FAKE_MONOTONIC": "1"})
                        self.assertEqual(lines, [
                            "observe 1 links for up to 600s (peers_before)",
                            env_json,
                            f"docker compose -p {p} -f {d}/compose.yaml -f {d}/skew.json up -d --pull never --no-deps --force-recreate -t 120 {slot}",
                            "install permanent neighbour entries in every run container (skewed)",
                            f"docker compose -p {p} -f {d}/compose.yaml up -d --pull never --no-deps --force-recreate -t 120 {slot}",
                            "install permanent neighbour entries in every run container (recreated)",
                            "observe 1 links for up to 600s (peers_recovered)",
                        ])
                    elif fault.action == "diskfull":
                        self.assertIsNone(setup)
                        self.assertEqual(lines, [
                            "observe 1 links for up to 600s (peers_before)",
                            f"fallocate -l '<available minus 8 MiB>' {d}/disk-data/workload-fill",
                            f"docker exec {p}-reg19 dash-cli -datadir=/data -conf=/etc/dash.conf -rpcconnect=127.0.0.1 gettxoutsetinfo none",
                            f"unlink {d}/disk-data/workload-fill",
                            f"docker start {p}-reg19",
                            "install permanent neighbour entries in every run container (restarted)",
                            "observe 1 links for up to 600s (peers_recovered)",
                        ])
                    elif fault.action == "partition":
                        self.assertEqual(setup["addnode"], fault.partner)
                        group = {slot, fault.partner}
                        hosts = {**st["slots"], gen.MIXER: "11.1.2.3"}
                        def rules(flag):
                            return sorted(
                                shlex.join(["sudo", "-n", "nsenter", f"--net=/var/run/docker/netns/<{s}>", "--",
                                            "iptables", "-w", "60", flag, *rule])
                                for s in st["slots"]
                                for rule in chaos.partition_rules(hosts, group, s, st["run_id"])
                            )
                        inserts, deletes = rules("-I"), rules("-D")
                        n_rules = len(inserts)
                        addnode = shlex.join(["docker", "exec", slot_name, "dash-cli", "-datadir=/data",
                                              "-conf=/etc/dash.conf", "-rpcconnect=127.0.0.1", "addnode",
                                              f"{st['slots'][fault.partner]}:{gen.P2P}", "onetry"])
                        probe = shlex.join(["docker", "exec", slot_name, "timeout", "10", "bash", "-c",
                                            'exec 3<>"/dev/tcp/$1/$2"', "bash", st["slots"]["node0"], str(gen.P2P)])
                        harness = shlex.join(["docker", "exec", f"{p}-harness", "dash-cli", "-datadir=/observations",
                                              f"-devnet={st['devnet_name']}", "-rpccookiefile=/rpc.cookie",
                                              f"-rpcconnect={st['slots'][slot]}", f"-rpcport={gen.RPC}", "getblockcount"])
                        self.assertEqual(lines[0], addnode)
                        self.assertEqual(lines[1], f"observe {len(st['slots'])} links for up to 600s (peers_before)")
                        self.assertEqual(sorted(lines[2:2 + n_rules]), inserts)
                        self.assertEqual(lines[2 + n_rules], probe)
                        self.assertEqual(lines[3 + n_rules], harness)
                        self.assertEqual(sorted(lines[4 + n_rules:4 + 2 * n_rules]), deletes)
                        self.assertEqual(lines[4 + 2 * n_rules:],
                                         [f"observe {len(st['slots'])} links for up to 600s (peers_recovered)"])

    def links_case(self, rows):
        fault = next(f for f in chaos.schedule(1, 48) if f.action == "kill")
        executor = chaos.Executor(state(), fault)
        calls = []
        polls = iter(rows)
        def rpc(slot, *args):
            calls.append((slot, *args))
            if args[0] != "getpeerinfo":
                raise AssertionError(f"unexpected rpc {args}")
            return json.dumps([{"addr": f"{ip}:19799", "id": 1, "version": 70240} for ip in next(polls)])
        return executor, calls, rpc

    def test_missing_link_fails_without_addnode(self):
        executor, calls, rpc = self.links_case(iter(lambda: ["11.1.2.99"], None))
        with patch.object(executor, "rpc", side_effect=rpc), patch.object(chaos, "RECOVERY", 0.7):
            with self.assertRaisesRegex(ValueError, r"timeout waiting for peers_recovered.*missing links \[\('reg\d+', 'node0'\)\]"):
                executor.linked("peers_recovered")
        self.assertGreater(len(calls), 1)
        self.assertEqual({c[1] for c in calls}, {"getpeerinfo"})
        self.assertNotIn("peers_recovered", executor.checks)

    def test_link_recovers_naturally(self):
        node0 = state()["slots"]["node0"]
        executor, calls, rpc = self.links_case([[], ["11.1.2.99"], [node0]])
        with patch.object(executor, "rpc", side_effect=rpc), patch.object(chaos.time, "sleep"):
            executor.linked("peers_recovered")
        self.assertEqual(len(calls), 3)
        self.assertTrue(executor.checks["peers_recovered"])

    def test_partition_setup_is_one_onetry_addnode(self):
        fault = next(f for f in chaos.schedule(1, 48) if f.action == "partition")
        executor = chaos.Executor(state(), fault)
        calls = []
        with patch.object(executor, "scoped", side_effect=lambda: calls.append(("scoped",))), \
                patch.object(executor, "rpc", side_effect=lambda *a: calls.append(a) or ""), \
                patch.object(chaos.life, "has_headroom", return_value=True):
            setup = executor.prepare()
        partner = state()["slots"][fault.partner]
        self.assertEqual(calls, [("scoped",), (fault.slot, "addnode", f"{partner}:{chaos.gen.P2P}", "onetry")])
        self.assertEqual(setup, {"slot": fault.slot, "addnode": fault.partner, "ip": partner, "mode": "onetry"})

        no_workload = {**state()}
        del no_workload["workload"]
        bad = chaos.Executor(no_workload, fault)
        with patch.object(bad, "rpc", side_effect=AssertionError("rpc before workload check")):
            with self.assertRaisesRegex(ValueError, "--workload"):
                bad.prepare()

    def test_linked_reports_unknown_when_all_probes_raise_rpc_errors(self):
        node0 = state()["slots"]["node0"]
        executor, _, rpc = self.links_case([[node0]])
        with patch.object(executor, "rpc", side_effect=rpc):
            executor.linked("peers_before")
        self.assertEqual(executor.missing, [])
        err = subprocess.CalledProcessError(1, ["dash-cli"], stderr="rpc down")
        with patch.object(executor, "rpc", side_effect=err), patch.object(chaos, "RECOVERY", 0.4):
            with self.assertRaisesRegex(ValueError, r"missing links unknown \(rpc errors\)"):
                executor.linked("peers_recovered")

    def restore_case(self, action, directory):
        fault = next(f for f in chaos.schedule(1, 48) if f.action == action)
        executor = chaos.Executor(state(), fault)
        executor.directory = Path(directory)
        commands = []
        return executor, commands

    def test_restore_ignores_headroom(self):
        refuse = AssertionError("restore waited for headroom")
        for failure in (None, RuntimeError("held")):
            with tempfile.TemporaryDirectory() as directory:
                executor, commands = self.restore_case("kill", directory)
                up = iter([False, True])
                with patch.object(chaos.gen, "output", side_effect=lambda *a: commands.append(a) or ""), \
                        patch.object(executor, "info", return_value={"State": {"Running": False}}), \
                        patch.object(executor, "rpc_available", side_effect=lambda: next(up, True)), \
                        patch.object(executor, "active", side_effect=failure), \
                        patch.object(chaos.life, "install_neighbours"), \
                        patch.object(chaos.life, "has_headroom", side_effect=refuse), \
                        patch.object(chaos.life, "headroom", side_effect=refuse):
                    if failure:
                        with self.assertRaisesRegex(RuntimeError, "held"):
                            executor.kill()
                    else:
                        executor.kill()
                self.assertEqual([c[:2] for c in commands], [("docker", "kill"), ("docker", "start")])

    def test_skew_restore_ignores_headroom(self):
        refuse = AssertionError("restore waited for headroom")
        with tempfile.TemporaryDirectory() as directory:
            executor, commands = self.restore_case("skew", directory)
            def output(*args):
                commands.append(args)
                if len(commands) == 1:
                    raise RuntimeError("skewed start failed")
                return ""
            with patch.object(chaos.gen, "output", side_effect=output), \
                    patch.object(chaos.life, "has_headroom", side_effect=refuse), \
                    patch.object(chaos.life, "headroom", side_effect=refuse):
                with self.assertRaisesRegex(RuntimeError, "skewed start failed"):
                    executor.skew()
            self.assertEqual(len(commands), 2)
            self.assertIn("-f", commands[0][4:])
            self.assertEqual(commands[1][:2], ("docker", "compose"))
            self.assertIn("--force-recreate", commands[1])
            self.assertNotIn(str(Path(directory) / "skew.json"), map(str, commands[1]))
            self.assertFalse((Path(directory) / "skew.json").exists())

    def test_link_recovers_after_a_dropped_retry(self):
        node0 = state()["slots"]["node0"]
        clock = [0.0]
        def sleep(seconds):
            clock[0] += seconds
        executor, calls, rpc = self.links_case(iter(lambda: [node0] if clock[0] >= 100 else ["11.1.2.99"], None))
        with patch.object(executor, "rpc", side_effect=rpc), patch.object(chaos.life.time, "monotonic", lambda: clock[0]), \
                patch.object(chaos.life.time, "sleep", sleep):
            executor.linked("peers_recovered")
        self.assertTrue(executor.checks["peers_recovered"])
        self.assertGreaterEqual(clock[0], 100)

    def test_partition_filters_only_opposite_slots(self):
        slots = state()["slots"]
        group = {"reg1", "reg13"}
        for slot in slots:
            blocked = {chain: set() for chain in ("INPUT", "OUTPUT")}
            for chain, _, _, direction, span, *target in chaos.partition_rules(slots, group, slot, "a"*32):
                self.assertEqual(direction, "--src-range" if chain == "INPUT" else "--dst-range")
                self.assertEqual(target[-2:], ["-j", "DROP"])
                lo, hi = [int(ipaddress.IPv4Address(i)) for i in span.split("-")]
                blocked[chain].update(str(ipaddress.IPv4Address(i)) for i in range(lo, hi+1))
            expected = {ip for s, ip in slots.items() if (s in group) != (slot in group)}
            self.assertEqual(blocked, {"INPUT": expected, "OUTPUT": expected})
            self.assertNotIn("11.1.2.2", expected)

    def test_isolate_verifies_detach_and_tcp_blocked(self):
        st = state()
        fault = next(f for f in chaos.schedule(1, 48) if f.action == "isolate")
        net = st["network"]
        slot_ip = st["slots"][fault.slot]
        for mode, attached, tcp_rc, should_pass in (
            ("ok", False, 1, True),
            ("still_attached", True, 1, False),
            ("tcp_open", False, 0, False),
        ):
            with self.subTest(mode=mode), tempfile.TemporaryDirectory() as tmp:
                executor = chaos.Executor(st, fault)
                executor.directory = Path(tmp)
                reconnected = []

                def command(*args):
                    if args[:3] == ("docker", "network", "connect"):
                        reconnected.append(args)
                    return "[]" if "getpeerinfo" in args else ""

                def info(slot):
                    if reconnected or attached:
                        return {"NetworkSettings": {"Networks": {net: {"IPAddress": slot_ip}}}}
                    return {"NetworkSettings": {"Networks": {}}}

                def run_sub(cmd, **kwargs):
                    return subprocess.CompletedProcess(cmd, tcp_rc)

                def once(probe, description, timeout=120):
                    if not probe():
                        raise ValueError(f"timeout waiting for {description}")
                    return True

                with patch.object(executor, "command", side_effect=command), \
                        patch.object(executor, "info", side_effect=info), \
                        patch.object(chaos.subprocess, "run", side_effect=run_sub), \
                        patch.object(chaos.life, "eventually", side_effect=once), \
                        patch.object(chaos.life, "install_neighbours"):
                    if should_pass:
                        executor.isolate()
                        self.assertTrue(executor.checks.get("network_detached"))
                        self.assertTrue(executor.checks.get("node0_tcp_blocked"))
                        self.assertTrue(executor.checks.get("zero_peers"))
                    else:
                        with self.assertRaises(ValueError):
                            executor.isolate()
                self.assertEqual(len(reconnected), 1)

    def test_diskfull_ignores_pre_fill_low_disk_log(self):
        with tempfile.TemporaryDirectory() as tmp:
            st = {**state(), "run_dir": tmp}
            fault = next(f for f in chaos.schedule(1, 48) if f.action == "diskfull")
            mount = Path(tmp) / "disk-data"
            log_file = mount / ("devnet-" + st["devnet_name"]) / "debug.log"
            log_file.parent.mkdir(parents=True)
            log_file.write_text("earlier episode: Disk space is too low!\n")
            for write_new in (False, True):
                with self.subTest(write_new=write_new):
                    executor = chaos.Executor(st, fault)

                    def output(*args):
                        if args[0] == "findmnt":
                            return "/dev/loop0"
                        if args[0] == "fallocate" and write_new:
                            with log_file.open("a") as f:
                                f.write("new episode: Disk space is too low!\n")
                        return ""

                    def once(probe, description, timeout=120):
                        if not probe():
                            raise ValueError(f"timeout waiting for {description}")
                        return True

                    with patch.object(chaos.gen, "output", side_effect=output), \
                            patch.object(chaos.life, "loops", return_value=["/dev/loop0"]), \
                            patch.object(chaos.life, "eventually", side_effect=once), \
                            patch.object(chaos.life, "install_neighbours"), \
                            patch.object(executor, "info", return_value={"State": {"Running": False}}), \
                            patch.object(executor, "rpc_available", return_value=True):
                        if write_new:
                            executor.diskfull()
                            self.assertTrue(executor.checks["low_disk_shutdown"])
                        else:
                            with self.assertRaisesRegex(ValueError, "low_disk_shutdown"):
                                executor.diskfull()

    def test_skew_checks_node0_peer_timeoffset(self):
        st = state()
        fault = next(f for f in chaos.schedule(1, 48) if f.action == "skew")
        ip = st["slots"][fault.slot]
        for mode, skewed_offset, should_pass in (("skewed", fault.offset, True), ("unskewed", 0, False)):
            with self.subTest(mode=mode), tempfile.TemporaryDirectory() as tmp:
                executor = chaos.Executor(st, fault)
                executor.directory = Path(tmp)
                phase = ["before"]

                def command(*args):
                    if args[:2] == ("docker", "compose"):
                        phase[0] = "skewed" if str(Path(tmp) / "skew.json") in map(str, args) else "restored"
                        return ""
                    if "getpeerinfo" in args:
                        offset = skewed_offset if phase[0] == "skewed" else 0
                        return json.dumps([{"addr": f"{ip}:41234", "version": 70240, "timeoffset": offset}])
                    if "date" in args:
                        raise AssertionError("skew should check node0 getpeerinfo timeoffset, not date")
                    return "1"

                def once(probe, description, timeout=120):
                    if not probe():
                        raise ValueError(f"timeout waiting for {description}")
                    return True

                with patch.object(executor, "command", side_effect=command), \
                        patch.object(chaos.life, "eventually", side_effect=once), \
                        patch.object(chaos.life, "install_neighbours"):
                    if should_pass:
                        executor.skew()
                        self.assertTrue(executor.checks["offset_observed"])
                        self.assertTrue(executor.checks["clock_restored"])
                    else:
                        with self.assertRaisesRegex(ValueError, "offset_observed"):
                            executor.skew()


if __name__ == "__main__":
    unittest.main()
