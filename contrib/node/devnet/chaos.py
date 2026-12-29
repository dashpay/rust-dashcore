#!/usr/bin/env -S python3 -I -B
"""Seeded, run-labelled fault injection on the private devnet bridge."""

import argparse
from concurrent.futures import ThreadPoolExecutor
from dataclasses import asdict, dataclass
import ipaddress
import json
import os
from pathlib import Path
import random
import shlex
import subprocess
import sys
import time

sys.path.insert(0, str(Path(__file__).resolve().parent))
import gen
import lifecycle as life

ACTIONS = ("kill", "partition", "isolate", "skew", "rolling", "diskfull")
ROLLING = "rolling: no rdashd (Core-only devnet, DEC-1989)"
ROLLING_SWAP = ("rolling: not landed; a dashd/rdashd swap rebinds the slot to the other implementation, and the"
                " judge admits only the role plan's implementation per slot (mixnet criteria binding_error)")
LIB = "/usr/lib/x86_64-linux-gnu/faketime/libfaketime.so.1"
RECOVERY = life.STEP_TIMEOUT
HEADROOM_WAIT = 600


class NoHeadroom(Exception):
    pass


@dataclass(frozen=True)
class Fault:
    block: int
    action: str
    slot: str
    partner: str
    offset: int


def schedule(seed, blocks):
    rng = random.Random(seed)
    result = []
    for start in range(0, blocks, 48):
        actions = list(ACTIONS)
        rng.shuffle(actions)
        for index, action in enumerate(actions):
            block = start + index * 8 + 1
            if block > blocks:
                break
            a, b = rng.sample(range(19), 2)
            result.append(Fault(block, action, "reg19" if action == "diskfull" else f"reg{a}",
                                f"reg{b}", rng.choice([-60, 60])))
    return result


def rolling_reason(state):
    return ROLLING_SWAP if "rust" in state["runs"].values() else ROLLING


def ranges(ips):
    values = sorted(map(ipaddress.IPv4Address, ips))
    start = end = values[0]
    for addr in values[1:]:
        if int(addr) != int(end) + 1:
            yield f"{start}-{end}"
            start = addr
        end = addr
    yield f"{start}-{end}"


def partition_rules(slots, group, slot, run_id):
    """slots may name the mixer, which stays on node0's side."""
    opposite = [ip for s, ip in slots.items() if (s in group) != (slot in group)]
    return [[chain, "-m", "iprange", direction, span, "-m", "comment", "--comment", "o12b-" + run_id,
             "-j", "DROP"] for span in ranges(opposite)
            for chain, direction in (("INPUT", "--src-range"), ("OUTPUT", "--dst-range"))]


def parallel(slots, fn):
    with ThreadPoolExecutor(max_workers=8) as pool:
        return dict(zip(slots, pool.map(fn, slots), strict=True))


# Calls that always answer. An empty answer is one that `docker exec` lost, and is asked for again.
READS = ("getblockcount", "getpeerinfo")


class Executor:
    def __init__(self, state, fault, dry=False, hold=False):
        self.state, self.fault, self.dry, self.hold = state, fault, dry, hold
        self.slots = state["slots"]
        self.directory = Path(state["run_dir"])
        self.slot = fault.slot
        self.group = {self.slot, fault.partner}
        self.checks = {}
        self.missing = []

    @property
    def hosts(self):
        return {**self.slots, gen.MIXER: gen.address(self.state, gen.MIXER)}

    def name(self, slot):
        return self.state["project"] + "-" + slot

    def info(self, slot):
        info, = json.loads(gen.output("docker", "inspect", self.name(slot)))
        if info["Config"]["Labels"].get(gen.RUN) != self.state["run_id"]:
            raise ValueError(f"container ownership mismatch for {slot}")
        return info

    def command(self, *args):
        if self.dry:
            print(shlex.join(map(str, args)))
            return ""
        return gen.output(*args)

    def cli(self, slot):
        return "rdash-cli" if self.state["runs"][slot] == "rust" else "dash-cli"

    def rpc(self, slot, *args):
        """Calls a node inside its container, where an isolated one still answers."""
        until = time.monotonic() + gen.RETRY_FOR
        while True:
            out = self.command("docker", "exec", self.name(slot), self.cli(slot), "-datadir=/data",
                               "-conf=/etc/dash.conf", "-rpcconnect=127.0.0.1", *map(str, args))
            if out or self.dry or args[0] not in READS or time.monotonic() > until:
                return out
            time.sleep(1)

    def peers(self, slot):
        return {p["addr"].rsplit(":", 1)[0]: p["id"] for p in json.loads(self.rpc(slot, "getpeerinfo"))
                if p["version"]}

    def connect(self, slot, peer):
        self.rpc(slot, "addnode", self.slots[peer] + f":{gen.P2P}", "onetry")

    def edges(self):
        return [(self.slot, "node0")] if self.fault.action != "partition" else [
            (s, "node0") for s in self.slots if s != "node0"] + [(self.slot, self.fault.partner)]

    def links(self):
        peers = parallel(sorted({s for s, _ in self.edges()}), self.peers)
        self.missing = [(s, p) for s, p in self.edges() if self.slots[p] not in peers[s]]
        return not self.missing

    def linked(self, name):
        if self.dry:
            print(f"observe {len(self.edges())} links for up to {RECOVERY}s ({name})")
            return
        self.missing = None
        try:
            life.eventually(self.links, name, RECOVERY)
        except ValueError as exc:
            missing = "unknown (rpc errors)" if self.missing is None else self.missing
            raise ValueError(f"{exc}; missing links {missing}") from exc
        self.checks[name] = True

    def prepare(self):
        if self.fault.action == "rolling":
            return None
        if not self.state.get("workload"):
            raise ValueError("start up.sh with --workload")
        if not self.dry:
            self.scoped()
            try:
                life.eventually(life.has_headroom, "150 GiB free on /work and load5 below 300", HEADROOM_WAIT)
            except ValueError as exc:
                raise NoHeadroom(str(exc)) from None
        if self.fault.action != "partition":
            return None
        self.connect(self.slot, self.fault.partner)
        return {"slot": self.slot, "addnode": self.fault.partner, "ip": self.slots[self.fault.partner], "mode": "onetry"}

    def active(self):
        if not self.dry:
            (self.directory / "phase").write_text("active-" + self.fault.action + "\n")
            if self.hold:
                time.sleep(600)

    def neighbours(self, reason):
        if self.dry:
            print(f"install permanent neighbour entries in every run container ({reason})")
            return
        life.install_neighbours(self.state, f"{self.fault.action}-{self.fault.block}/{reason}")
        self.checks["neighbours_" + reason] = True

    def check(self, name, probe):
        if not self.dry:
            life.eventually(probe, name)
            self.checks[name] = True

    def scoped(self):
        network, = json.loads(gen.output("docker", "network", "inspect", self.state["network"]))
        if not network["Internal"] or network["Labels"].get(gen.RUN) != self.state["run_id"]:
            raise ValueError("expected this run's internal network")
        targets = self.slots if self.fault.action == "partition" else [self.slot]
        for slot, info in parallel(targets, self.info).items():
            nets = info["NetworkSettings"]["Networks"]
            if list(nets) != [self.state["network"]] or nets[self.state["network"]]["IPAddress"] != self.slots[slot]:
                raise ValueError(f"unexpected network attachment for {slot}")

    def execute(self):
        if self.fault.action == "rolling":
            return {"NotRun": rolling_reason(self.state)}
        if not self.state.get("workload"):
            raise ValueError("start up.sh with --workload")
        if not self.dry:
            self.scoped()
        self.linked("peers_before")
        getattr(self, self.fault.action)()
        self.linked("peers_recovered")
        if not self.dry:
            (self.directory / "phase").write_text("ready\n")
        return self.checks

    def kill(self):
        try:
            self.command("docker", "kill", self.name(self.slot))
        except subprocess.CalledProcessError:
            pass  # Docker stops waiting after some seconds on a loaded host; the check waits longer.
        try:
            def down():
                return not self.info(self.slot)["State"]["Running"] and not self.rpc_available()
            self.check("rpc_down", down)
            self.active()
        finally:
            self.command("docker", "start", self.name(self.slot))
        self.neighbours("restarted")
        self.check("rpc_recovered", self.rpc_available)

    def rpc_available(self):
        try:
            return bool(self.rpc(self.slot, "getblockcount"))
        except subprocess.CalledProcessError:
            return False

    def rules(self, slot, add):
        if self.dry:
            ns = f"/var/run/docker/netns/<{slot}>"
        else:
            info = self.info(slot)
            if not info["State"]["Running"] and not add:
                return
            ns = info["NetworkSettings"]["SandboxKey"]
            if Path(ns).parent != Path("/var/run/docker/netns") or Path(ns).name == "default":
                raise ValueError("unexpected container network namespace")
        base = ["sudo", "-n", "nsenter", "--net=" + ns, "--", "iptables", "-w", "60"]
        for rule in partition_rules(self.hosts, self.group, slot, self.state["run_id"]):
            if not add and not self.dry:
                check = subprocess.run([*base, "-C", *rule], capture_output=True)
                if check.returncode == 1:
                    continue
                check.check_returncode()
            self.command(*base, "-I" if add else "-D", *rule)
            if not add and not self.dry:
                if subprocess.run([*base, "-C", *rule], capture_output=True).returncode != 1:
                    raise ValueError(f"partition rule survived on {slot}")

    def tcp_probe(self):
        return ["docker", "exec", self.name(self.slot), "timeout", "10", "bash", "-c",
                'exec 3<>"/dev/tcp/$1/$2"', "bash"]

    def partition(self):
        marker = self.directory / "partition-active"
        if not self.dry:
            gen.write_json(marker, asdict(self.fault))
        try:
            parallel(self.slots, lambda s: self.rules(s, True))
            if not self.dry:
                def sever(slot):
                    for peer in json.loads(self.rpc(slot, "getpeerinfo")):
                        host = peer["addr"].rsplit(":", 1)[0]
                        if any(ip == host and (s in self.group) != (slot in self.group)
                               for s, ip in self.hosts.items()):
                            self.disconnect_peer(slot, peer["id"])
                parallel(self.slots, sever)
            def divided():
                peers = parallel(self.slots, self.peers)
                for slot, hosts in peers.items():
                    inside = {ip for s, ip in self.hosts.items() if (s in self.group) == (slot in self.group)}
                    if not hosts or set(hosts) - inside:
                        return False
                return all(self.slots[peer] in peers[slot] for slot, peer in self.edges()
                           if (slot in self.group) == (peer in self.group))
            self.check("cross_group_down_intra_group_up", divided)
            probe = self.tcp_probe()
            if self.dry:
                self.command(*probe, self.slots["node0"], gen.P2P)
            else:
                def blocked():
                    status = subprocess.run([*probe, self.slots["node0"], str(gen.P2P)], capture_output=True)
                    return status.returncode == 124
                self.check("cross_group_tcp_blocked", blocked)
                def allowed():
                    self.command(*probe, self.slots[self.fault.partner], str(gen.P2P))
                    return True
                self.check("intra_group_tcp_allowed", allowed)
            def harness(slot):
                return self.command("docker", "exec", self.name("harness"), self.cli(slot), "-datadir=/observations", "-devnet=" +
                                    self.state["devnet_name"], "-rpccookiefile=/rpc.cookie",
                                    "-rpcconnect=" + self.slots[slot], f"-rpcport={gen.RPC}", "getblockcount")
            if self.dry:
                harness(self.slot)
            else:
                self.check("harness_rpc", lambda: all(parallel(self.slots, harness).values()))
            self.active()
        finally:
            parallel(self.slots, lambda s: self.rules(s, False))
            if not self.dry:
                marker.unlink()

    def disconnect_peer(self, slot, peer_id):
        try:
            self.rpc(slot, "disconnectnode", "", peer_id)
        except subprocess.CalledProcessError as exc:
            if "not found" not in exc.stderr.lower() and "not connected" not in exc.stderr.lower():
                raise

    def isolate(self):
        net = self.state["network"]
        try:
            self.command("docker", "network", "disconnect", net, self.name(self.slot))
            self.check("network_detached", lambda: net not in self.info(self.slot)["NetworkSettings"]["Networks"])
            probe = self.tcp_probe()
            if self.dry:
                self.command(*probe, self.slots["node0"], gen.P2P)
            else:
                def blocked():
                    status = subprocess.run([*probe, self.slots["node0"], str(gen.P2P)], capture_output=True)
                    return status.returncode in (1, 124)
                self.check("node0_tcp_blocked", blocked)
            def alone():
                for p in json.loads(self.rpc(self.slot, "getpeerinfo")):
                    self.disconnect_peer(self.slot, p["id"])
                return not json.loads(self.rpc(self.slot, "getpeerinfo"))
            self.check("zero_peers", alone)
            self.active()
        finally:
            self.command("docker", "network", "connect", "--ip", self.slots[self.slot], net, self.name(self.slot))
        self.check("same_ip_restored", lambda:
                   self.info(self.slot)["NetworkSettings"]["Networks"][net]["IPAddress"] == self.slots[self.slot])
        self.neighbours("reconnected")

    def peer_timeoffset(self, expected):
        ip = self.slots[self.slot]
        peers = [p for p in json.loads(self.rpc("node0", "getpeerinfo"))
                 if p.get("version") and p["addr"].rsplit(":", 1)[0] == ip]
        return bool(peers) and all(abs(p["timeoffset"] - expected) < 3 for p in peers)

    def skew(self):
        overlay = self.directory / "skew.json"
        base = ["docker", "compose", "-p", self.state["project"], "-f", self.directory / "compose.yaml"]
        # On a loaded host a node needs longer to stop than Compose's 10 s.
        up = ["up", "-d", "--pull", "never", "--no-deps", "--force-recreate", "-t", "120", self.slot]
        env = {"LD_PRELOAD": LIB, "FAKETIME": f"{self.fault.offset:+}s", "FAKETIME_DONT_FAKE_MONOTONIC": "1"}
        if not self.dry:
            gen.write_json(overlay, {"services": {self.slot: {"environment": env}}})
        else:
            print(json.dumps(env))
        try:
            self.command(*base, "-f", overlay, *up)
            self.neighbours("skewed")
            self.check("offset_observed", lambda: self.rpc_available() and self.peer_timeoffset(self.fault.offset))
            self.active()
        finally:
            self.command(*base, *up)
            if not self.dry:
                overlay.unlink()
        self.neighbours("recreated")
        self.check("clock_restored", lambda: self.rpc_available() and self.peer_timeoffset(0))

    def diskfull(self):
        # Dash Core v24.0.2 util/fs_helpers.cpp:107-113 (50 MiB CheckDiskSpace),
        # validation.cpp:3062-3063, 3100-3101 (AbortNode "Disk space is too low!"),
        # rpc/blockchain.cpp:1238 (gettxoutsetinfo ForceFlushStateToDisk).
        directory, backing, mount = life.disk_paths(self.state)
        filler = mount / "workload-fill"
        log_path = mount / ("devnet-" + self.state["devnet_name"]) / "debug.log"
        offset = 0
        size = "<available minus 8 MiB>"
        if not self.dry:
            source = gen.output("findmnt", "-n", "-o", "SOURCE", "--mountpoint", mount)
            if source not in life.loops(backing) or self.slot != "reg19":
                raise ValueError("refusing to fill a non-run filesystem")
            offset = log_path.stat().st_size if log_path.exists() else 0
            info = os.statvfs(mount)
            size = str(info.f_bavail * info.f_frsize - 8 * 1024**2)
        try:
            self.command("fallocate", "-l", size, filler)
            try:
                self.rpc(self.slot, "gettxoutsetinfo", "none")
            except subprocess.CalledProcessError:
                pass
            def low_disk():
                if self.info(self.slot)["State"]["Running"] or not log_path.exists():
                    return False
                with log_path.open("rb") as f:
                    f.seek(offset)
                    return b"Disk space is too low!" in f.read()
            self.check("low_disk_shutdown", low_disk)
            self.active()
        finally:
            if self.dry:
                print(shlex.join(["unlink", str(filler)]))
            else:
                filler.unlink(missing_ok=True)
            self.command("docker", "start", self.name(self.slot))
        self.neighbours("restarted")
        self.check("rpc_recovered", self.rpc_available)


def clear_partition(state):
    path = Path(state["run_dir"]) / "partition-active"
    executor = Executor(state, Fault(**json.loads(path.read_text())))
    names = set(gen.output("docker", "ps", "--format", "{{.Names}}", "--filter",
                          f"label={gen.RUN}={state['run_id']}").split())
    parallel([s for s in executor.slots if executor.name(s) in names], lambda s: executor.rules(s, False))
    path.unlink()


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("action", choices=ACTIONS)
    parser.add_argument("--run-dir", type=Path, default=os.environ.get("DEVNET_RUN_DIR"), required="DEVNET_RUN_DIR" not in os.environ)
    parser.add_argument("--seed", type=int, default=1)
    parser.add_argument("--dry-run", action="store_true",
                        help="print mutating commands and peer/neighbour steps without executing (read-only probes such as docker inspect, findmnt and iptables -C are omitted)")
    parser.add_argument("--hold-active", action="store_true", help="hold for the teardown signal test")
    args = parser.parse_args()
    fault = next(f for f in schedule(args.seed, 48) if f.action == args.action)
    executor = Executor(life.state_at(args.run_dir), fault, args.dry_run, args.hold_active)
    setup = executor.prepare()
    print(json.dumps({"setup": setup, "checks": executor.execute()}))
