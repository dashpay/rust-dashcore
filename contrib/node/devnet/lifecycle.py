"""Host operations shared by devnet startup, teardown and its signal tests."""

import argparse
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
import ipaddress
import json
import os
from pathlib import Path
import re
import shutil
import signal
import subprocess
import sys
import time

sys.path.insert(0, str(Path(__file__).resolve().parent))
import gen


def docker(*args, **kwargs):
    if not kwargs.get("capture_output"):
        kwargs.setdefault("stderr", subprocess.PIPE)  # what it says decides whether it is run again
    return gen.docker(lambda: subprocess.run(["docker", *args], check=True, text=True, **kwargs))


def objects(kind, *labels):
    filters = [arg for label in labels for arg in ("--filter", "label=" + label)]
    args = ["docker", kind, "ls", "-q", *filters]
    if kind == "container":
        args.append("-a")
    return gen.output(*args).split()


KINDS = ("container", "network", "volume", "image")


def preflight(subnet):
    net = gen.network(subnet)
    gen.check_addresses(net)
    headroom()
    gen.output("docker", "info", "--format", "{{.ServerVersion}}")
    for kind in KINDS:
        if objects(kind, gen.RUN, f"{gen.SUBNET}={net}"):
            raise ValueError(f"leftover {kind} on {net}; run down.sh --force --subnet {net}")


SOAK_FREE_GIB = 190  # the build host stops every job below this


def has_headroom(minimum_gib=150):
    return shutil.disk_usage("/work").free >= minimum_gib * 1024**3 and os.getloadavg()[1] < 300


def headroom():
    if not has_headroom():
        raise ValueError("need 150 GiB free on /work and load5 below 300")


def state_at(directory):
    data = json.loads((directory / "state.json").read_text())
    slots = gen.parse_slots({"v": 1, "context": "devnet", "slots": [
        {"slot": slot, "runs": kind} for slot, kind in data["runs"].items()]})
    expected = gen.state_for(gen.network(data["subnet"]), slots, data["devnet_name"],
                             directory.resolve(), data["run_id"], data.get("consensus"), data.get("harness"), data.get("workload", False), data.get("soak", False))
    if "consensus" not in data and "harness" not in data:
        del expected["consensus"], expected["harness"]
    if data != expected:
        raise ValueError(f"inconsistent state in {directory}")
    return data


def disk_paths(state):
    directory = Path(state["run_dir"]).resolve()
    return directory, directory / "disk.ext4", directory / "disk-data"


def loops(backing):
    return [line.split(":", 1)[0] for line in gen.output(
        "sudo", "-n", "losetup", "-j", backing).splitlines()]


def run_dir_mounts(run_dir):
    prefix = str(Path(run_dir)) + "/"
    targets = [t for t in gen.output("findmnt", "-rn", "-o", "TARGET").splitlines() if t.startswith(prefix)]
    backs = [line for line in gen.output("sudo", "-n", "losetup", "-n", "-l", "-O", "NAME,BACK-FILE").splitlines()
             if prefix in line]
    return targets + backs


def firewall_snapshot(directory, suffix):
    path = directory / f"firewall.{suffix}"
    with open(os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC | os.O_NOFOLLOW, 0o600), "wb") as out:
        subprocess.run(["sudo", "-n", "iptables-save"], check=True, stdout=out)
    return path


def docker_owned(chain):
    return chain.startswith("DOCKER") and chain != "DOCKER-USER"


def docker_interface(name, bridge):
    return name != bridge and name.startswith(("docker", "br-"))


def foreign_docker_rule(table, words, bridge, network):
    def value(flag):
        for i, word in enumerate(words[:-1]):
            if word == flag:
                negated = i > 0 and words[i - 1] == "!"
                return words[i + 1], negated
        return None, False
    def outside(flag):
        text, _ = value(flag)
        try:
            return text is not None and not ipaddress.ip_network(text, strict=False).overlaps(network)
        except ValueError:
            return False
    target = words[-1] if words[-2:-1] == ["-j"] else None
    if table == "raw" and words[1] == "PREROUTING" and target == "DROP":
        interface, negated = value("-i")
        return (negated and outside("-d") and words[words.index("-d") + 1].endswith("/32")
                and (interface == "lo" or docker_interface(interface, bridge)))
    if table == "nat" and words[1] == "POSTROUTING" and target == "MASQUERADE":
        interface, negated = value("-o")
        return negated and outside("-s") and docker_interface(interface or "", bridge)
    return False


def firewall_rules(path, bridge, subnet):
    rules = []
    table = None
    network = ipaddress.ip_network(subnet)
    for line in path.read_text().splitlines():
        if not line or line.startswith("#") or line == "COMMIT":
            continue
        if line.startswith("*"):
            table = line[1:]
            continue
        words = line.split()
        if line.startswith(":"):
            if docker_owned(words[0][1:]):
                continue
            rules.append((table, " ".join(words[:2])))
            continue
        if words[:1] == ["-A"]:
            if docker_owned(words[1]):
                continue
            if foreign_docker_rule(table, words, bridge, network):
                continue
        rules.append((table, line))
    return rules


def firewall_changes(before, after, bridge, subnet):
    old = Counter(firewall_rules(before, bridge, subnet))
    new = Counter(firewall_rules(after, bridge, subnet))
    return sorted((new - old).elements()), sorted((old - new).elements())


def prepare_disk(state):
    directory, backing, mount = disk_paths(state)
    firewall_snapshot(directory, "before")
    mount.mkdir(mode=0o700)
    with backing.open("xb") as f:
        f.truncate(1024**3)
    subprocess.run(["mkfs.ext4", "-q", "-m", "0", "-E", f"root_owner={os.getuid()}:{os.getgid()}",
                    backing], check=True)
    device = gen.output("sudo", "-n", "losetup", "--find", "--show", backing)
    subprocess.run(["sudo", "-n", "mount", "-o", "nodev,nosuid,noexec", device, mount], check=True)
    if state.get("soak"):
        mount.chmod(0o700)
    if gen.output("findmnt", "-n", "-o", "SOURCE", "--mountpoint", mount) != device:
        raise ValueError("loop mount source mismatch")


def remove_disk(state):
    _, backing, mount = disk_paths(state)
    devices = loops(backing)
    if mount.is_mount():
        source = gen.output("findmnt", "-n", "-o", "SOURCE", "--mountpoint", mount)
        if source not in devices:
            raise ValueError("refusing to unmount a different backing device")
        subprocess.run(["sudo", "-n", "umount", mount], check=True)
    for device in loops(backing):
        subprocess.run(["sudo", "-n", "losetup", "-d", device], check=True)
    if devices:
        eventually(lambda: not loops(backing), "loop detach")
    if state.get("soak") and backing.exists():
        backing.replace(Path(state["run_dir"]) / "datadirs/reg19.ext4")
    else:
        backing.unlink(missing_ok=True)
    if mount.exists():
        mount.rmdir()


def build(state):
    if state.get("workload"):
        prepare_disk(state)
    label_args = [arg for k, v in gen.labels(state).items() for arg in ("--label", f"{k}={v}")]
    for kind, tag in state["images"].items():
        subprocess.run(["setpriv", "--pdeathsig", "TERM", "--", "docker", "build", "--network=none",
                        "--pull=false", *label_args, "-t", tag, str(Path(state["run_dir"]) / "build" / kind)],
                       check=True)


RPC_TIMEOUT = 60
SOAK_RPC_TIMEOUT = 300


def rpc(state, slot, *args, timeout=RPC_TIMEOUT):
    """Calls a node with its own client, run on the host: on a loaded host `docker exec` can lose a command's output."""
    if state.get("soak"):
        timeout = max(timeout, SOAK_RPC_TIMEOUT)
    kind, cli = ("rust", "rdash-cli") if state["runs"].get(slot) == "rust" else ("dashd", "dash-cli")
    directory = Path(state["run_dir"])
    node = directory / "nodes" / slot
    return subprocess.run([directory / "build" / kind / cli, f"-datadir={node}", f"-conf={node / 'dash.conf'}",
                           f"-rpcconnect={gen.address(state, slot)}", f"-rpcport={gen.RPC}", *args],
                          text=True, capture_output=True, check=True, timeout=timeout).stdout.strip()


# How long a step may take before the run fails. The host is shared, and its load passes 300 at times.
STEP_TIMEOUT = 600


def eventually(probe, description, timeout=STEP_TIMEOUT):
    until = time.monotonic() + timeout
    detail = ""
    while time.monotonic() < until:
        try:
            result = probe()
            if result and time.monotonic() <= until:
                return result
        except (subprocess.CalledProcessError, subprocess.TimeoutExpired) as exc:
            detail = str(getattr(exc, "stderr", "") or exc)
        time.sleep(0.3)
    raise ValueError(f"timeout waiting for {description}: {detail.strip()}")


def run_endpoints(state):
    ids = gen.output("docker", "ps", "-q", "--filter", f"label={gen.RUN}={state['run_id']}").split()
    endpoints = []
    for info in json.loads(gen.output("docker", "inspect", *ids)) if ids else []:
        if info["Config"]["Labels"].get(gen.RUN) != state["run_id"]:
            raise ValueError("container ownership mismatch")
        net = info["NetworkSettings"]["Networks"].get(state["network"])
        if info["State"]["Running"] and info["State"]["Pid"] and net and net.get("IPAddress") and net.get("MacAddress"):
            endpoints.append({"name": info["Name"].lstrip("/"), "pid": info["State"]["Pid"],
                              "ip": net["IPAddress"], "mac": net["MacAddress"].lower()})
    return sorted(endpoints, key=lambda e: ipaddress.IPv4Address(e["ip"]))


def expected_neighbours(endpoints, endpoint):
    return {e["ip"]: e["mac"] for e in endpoints if e["ip"] != endpoint["ip"]}


def neighbour_batch(endpoints, endpoint, dev):
    return "".join(f"neigh replace {ip} lladdr {mac} nud permanent dev {dev}\n"
                   for ip, mac in expected_neighbours(endpoints, endpoint).items())


def in_namespace(endpoint, *args, data=None):
    return subprocess.run(["sudo", "-n", "nsenter", "-t", str(endpoint["pid"]), "-n", *args], input=data,
                          check=True, text=True, capture_output=True).stdout


def namespace_device(endpoint):
    rows = json.loads(in_namespace(endpoint, "ip", "-j", "-4", "addr", "show"))
    dev, = [r["ifname"] for r in rows for a in r.get("addr_info", []) if a.get("local") == endpoint["ip"]]
    return dev


def permanent_neighbours(endpoint, dev):
    rows = json.loads(in_namespace(endpoint, "ip", "-j", "-4", "neigh", "show", "nud", "permanent", "dev", dev) or "[]")
    return {r["dst"]: r.get("lladdr", "").lower() for r in rows}


def host_proc(path):
    # The kernel shows the neighbour table's counters and limits only in the first network namespace.
    if Path(path).exists():
        return Path(path).read_text()
    return gen.output("sudo", "-n", "nsenter", "-t", "1", "-n", "cat", path)


def arp_stats():
    header, *rows = [line.split() for line in host_proc("/proc/net/stat/arp_cache").splitlines()]
    column = header.index("table_fulls")
    return {"scope": "host-wide, every namespace", "table_fulls": sum(int(row[column], 16) for row in rows),
            "table_entries": int(rows[0][header.index("entries")], 16),
            "gc_thresh3": int(host_proc("/proc/sys/net/ipv4/neigh/default/gc_thresh3"))}


def arp_table_fulls():
    return arp_stats()["table_fulls"]


def install_neighbours(state, reason):
    endpoints = run_endpoints(state)
    names = {e["name"] for e in endpoints}
    required = {f"{state['project']}-{slot}" for slot in state["slots"]}
    if reason != "up" and state.get("harness"):
        required.add(state["project"] + "-harness")
    if required - names:
        raise ValueError(f"run containers missing from the network: {sorted(required - names)}")

    def install(endpoint):
        dev = namespace_device(endpoint)
        in_namespace(endpoint, "ip", "-batch", "-", data=neighbour_batch(endpoints, endpoint, dev))
        return permanent_neighbours(endpoint, dev) == expected_neighbours(endpoints, endpoint)

    with ThreadPoolExecutor(max_workers=8) as pool:
        installed = dict(zip((e["name"] for e in endpoints), pool.map(install, endpoints)))
    wrong = sorted(name for name, ok in installed.items() if not ok)
    if wrong:
        raise ValueError(f"permanent neighbour entries do not match docker inspect in {wrong}")
    if run_endpoints(state) != endpoints:
        raise ValueError("a run container restarted while its neighbour entries were installed")
    record = {"t": round(time.time(), 3), "reason": reason, "containers": len(endpoints),
              "entries": len(endpoints) * (len(endpoints) - 1), **arp_stats()}
    with (Path(state["run_dir"]) / "neighbours.jsonl").open("a") as log:
        log.write(json.dumps(record, sort_keys=True) + "\n")
    return record


def host_permanent_neighbours(subnet):
    net = gen.network(subnet)
    rows = json.loads(gen.output("ip", "-j", "-4", "neigh", "show", "nud", "permanent") or "[]")
    return sorted(r["dst"] for r in rows if ipaddress.IPv4Address(r["dst"]) in net)


def check_peering(state, restarted=False):
    slots = state["slots"]
    directory = Path(state["run_dir"])
    install_neighbours(state, "restart" if restarted else "up")
    with ThreadPoolExecutor(max_workers=8) as pool:
        def all_slots(fn):
            return dict(zip(slots, pool.map(fn, slots)))

        (directory / "phase").write_text("rpc-wait\n")
        eventually(lambda: all_slots(lambda slot: rpc(state, slot, "getblockcount")), "slot RPC")
        (directory / "phase").write_text("peering\n")

        def peers(slot):
            return sorted(p["addr"].rsplit(":", 1)[0]
                          for p in json.loads(rpc(state, slot, "getpeerinfo"))
                          if p["version"] > 0)

        def topology():
            connections = all_slots(peers)
            if connections["node0"] != sorted(ip for slot, ip in slots.items() if slot != "node0"):
                return None
            if all(slots["node0"] in connections[s] for s in slots if s != "node0"):
                return connections

        connections = eventually(topology, "node0 peer connections")

        def advertises(slot):
            addresses = json.loads(rpc(state, slot, "getnetworkinfo"))["localaddresses"]
            return any(a["address"] == slots[slot] and a["port"] == gen.P2P for a in addresses)

        local = all_slots(advertises)
        if not all(local.values()):
            raise ValueError(f"missing externalip: {[s for s in slots if not local[s]]}")
        if not restarted:
            if state.get("harness"):
                rpc(state, "node0", "-named", "createwallet", "wallet_name=seed",
                    "descriptors=false", "load_on_startup=true")
            else:
                rpc(state, "node0", "createwallet", "seed")
        after_start = {}
        if state.get("harness") and restarted:
            address, = json.loads((directory / "nodes.json").read_text())["coinbase"]
        else:
            address = rpc(state, "node0", "getnewaddress")
        if state.get("harness") and not restarted:
            start_harness(state, address)
            observed = peers("node0")
            if observed != connections["node0"]:
                raise ValueError("node0 P2P peers changed after starting the harness")
            after_start["peers_after_harness"] = observed
        mined = json.loads(rpc(state, "node0", "generatetoaddress", "3", address))
        if len(mined) != 3:
            raise ValueError(f"mined {len(mined)} blocks")

        def tips():
            current = all_slots(lambda slot: rpc(state, slot, "getbestblockhash"))
            if set(current.values()) == {mined[-1]}:
                return current

        agreed = eventually(tips, "common mined tip")
        chain = json.loads(rpc(state, "node0", "getblockchaininfo"))["chain"]
        gen.write_json(directory / ("peering-restarted.json" if restarted else "peering.json"), {"peers": connections, "externalip": local,
                       "mined": mined, "tips": agreed, "common_tip": mined[-1], "chain": chain, **after_start})
        (directory / "phase").write_text("ready\n")


def start_mixer(state):
    """Start the second wallet node, which a CoinJoin session needs beside node0."""
    directory = Path(state["run_dir"])
    conf = directory / "nodes" / gen.MIXER / "dash.conf"
    spork = next(line for line in (directory / "nodes/node0/dash.conf").read_text().splitlines()
                 if line.startswith("sporkaddr="))
    conf.chmod(0o644)
    with conf.open("a") as f:
        f.write(spork + "\n")
    conf.chmod(0o444)
    docker("compose", "-p", state["project"], "-f", str(directory / "compose.yaml"),
           "up", "-d", "--pull", "never", "--no-deps", gen.MIXER)
    install_neighbours(state, gen.MIXER)


def start_harness(state, address):
    directory = Path(state["run_dir"])
    nodes = directory / "nodes.json"
    config = json.loads(nodes.read_text())
    config["coinbase"] = {address: "node0"}
    gen.write_nodes(nodes, config)
    observations = directory / "observations"
    os.mkfifo(observations / "watch.events", mode=0o600)
    headroom()
    docker("compose", "-p", state["project"], "-f", str(directory / "compose.yaml"),
           "up", "-d", "--pull", "never", "harness")
    install_neighbours(state, "harness")

    def first_watermark():
        if (observations / "watch.exit").exists():
            raise ValueError("watcher exited before mining; see observations/watch.log")
        log = observations / "obs.jsonl"
        if log.exists():
            with log.open("rb") as f:
                for line in f:
                    if line.endswith(b"\n"):
                        record = json.loads(line)
                        if record["kind"] == "Watermark":
                            if record["height"] != 1:
                                raise ValueError("watcher missed devnet height 1")
                            return True
        return False

    eventually(first_watermark, "height-1 watcher watermark")


def label_only_state(labels, subnet):
    run_id = labels[gen.RUN]
    if labels.get(gen.SUBNET) != subnet or not re.fullmatch(r"[a-f0-9]{32}", run_id):
        raise ValueError("Docker labels disagree with subnet or run id")
    project = "o12b-devnet-" + run_id
    return {"label_only": True, "run_id": run_id, "project": project, "network": project + "-net",
            "bridge": "o12b-" + run_id[:10], "subnet": subnet, "run_dir": labels[gen.DIRECTORY],
            "slots": {}, "images": {}}


INSPECT_PASSES = 5
MISSING = {
    "container": r"No such container: (\S+)",
    "network": r"network (\S+) not found",
    "volume": r"get (\S+): no such volume",
    "image": r"No such image: (\S+?)(?::latest)?",
}


def missing_objects(kind, stderr):
    lines = [line.strip() for line in (stderr or "").splitlines() if line.strip()]
    matches = [re.fullmatch("Error response from daemon: " + MISSING[kind], line) for line in lines]
    return {m[1] for m in matches} if matches and all(matches) else set()


def inspect_labelled(kind, *labels):
    for _ in range(INSPECT_PASSES):
        ids = objects(kind, *labels)
        if not ids:
            return []
        try:
            return json.loads(gen.output("docker", kind, "inspect", *ids))
        except subprocess.CalledProcessError as exc:
            missing = missing_objects(kind, exc.stderr)
            if not missing or missing != set(ids) - set(objects(kind, *labels)):
                raise
    raise ValueError(f"labelled {kind}s kept changing across {INSPECT_PASSES} inspections")


def subnet_runs(subnet):
    found = {}
    for kind in KINDS:
        for obj in inspect_labelled(kind, gen.RUN, f"{gen.SUBNET}={subnet}"):
            labels = obj.get("Config", obj)["Labels"]
            directory = Path(labels[gen.DIRECTORY])
            if (directory / "state.json").is_file():
                state = state_at(directory)
                if gen.labels(state) != {k: labels[k] for k in gen.labels(state)} or state["subnet"] != subnet:
                    raise ValueError("Docker labels and run state disagree")
            else:
                state = label_only_state(labels, subnet)
                prior = found.get(state["run_id"])
                if prior and prior["run_dir"] != state["run_dir"]:
                    raise ValueError("Docker labels disagree across objects")
            found[state["run_id"]] = state
    return list(found.values())


def route_for(subnet):
    return gen.output("ip", "-4", "route", "show", "exact", subnet)


def inventory(state):
    return {kind: objects(kind, f"{gen.RUN}={state['run_id']}") for kind in KINDS}


def named_objects(state):
    project = state["project"]
    found = {}
    containers = gen.output("docker", "container", "ls", "-aq", "--filter", f"name=^/{project}-").split()
    if containers:
        found["container"] = containers
    networks = gen.output("docker", "network", "ls", "-q", "--filter", f"name=^{state['network']}$").split()
    if networks:
        found["network"] = networks
    expected_volumes = {f"{project}-{slot}-data" for slot in state["slots"]}
    volumes = [v for v in gen.output("docker", "volume", "ls", "-q", "--filter", f"name={project}-").split()
               if v in expected_volumes or (state.get("label_only") and v.startswith(f"{project}-") and v.endswith("-data"))]
    if volumes:
        found["volume"] = volumes
    tags = list(state.get("images", {}).values())
    if tags:
        ref_args = [arg for tag in tags for arg in ("--filter", f"reference={tag}")]
        images = gen.output("docker", "image", "ls", "-q", *ref_args).split()
    else:
        images = gen.output("docker", "image", "ls", "-q", "--filter", f"reference={project}-*:run").split()
    if images:
        found["image"] = images
    if subprocess.run(["ip", "link", "show", state["bridge"]], capture_output=True, text=True).returncode == 0:
        found["bridge"] = [state["bridge"]]
    return found


def verify(state):
    remaining = {k: v for k, v in inventory(state).items() if v}
    named = named_objects(state)
    route = route_for(state["subnet"])
    host = host_permanent_neighbours(state["subnet"])
    if host:
        raise ValueError(f"permanent neighbour entries for the run subnet remain on the host: {host}")
    if state.get("label_only"):
        left = run_dir_mounts(state["run_dir"])
        if left:
            raise ValueError(f"label-only teardown: a loop device or mount under the run dir remains: {left}")
    if state.get("workload"):
        directory, backing, mount = disk_paths(state)
        routes = json.loads(gen.output("ip", "-j", "-4", "route", "show", "table", "all"))
        gen.check_routes(gen.network(state["subnet"]), routes, ())
        if any((directory / f).exists() for f in ("skew.json", "partition-active")):
            raise ValueError("workload action state remains")
        if backing.exists() or mount.is_mount() or loops(backing):
            raise ValueError("workload loop device, backing file or mount remains")
        before = directory / "firewall.before"
        if before.exists():
            after = firewall_snapshot(directory, "after")
            after_text = after.read_text()
            subnet_prefix = state["subnet"].rsplit(".", 1)[0] + "."
            if (state["bridge"] in after_text or state["run_id"] in after_text
                    or re.search(r"(?<![0-9.])" + re.escape(subnet_prefix), after_text)):
                raise ValueError("host firewall still references the run")
            added, removed = firewall_changes(before, after, state["bridge"], state["subnet"])
            if added or removed:
                raise ValueError(f"host firewall changed: {len(added)} added, {len(removed)} removed;"
                                 " see private before/after snapshots")
    if remaining or named or route:
        raise ValueError(f"teardown incomplete: objects={remaining}, named={named}, route={route!r}")


def copy_logs(state, volumes):
    project = state["project"]
    where = f"/data/devnet-{state['devnet_name']}/debug.log"
    tags = [arg for k, v in gen.labels(state).items() for arg in ("--label", f"{k}={v}")]
    if state.get("soak"):
        root = Path(state["run_dir"])
        for slot in (*state["slots"], gen.MIXER):
            data = root / "disk-data" if slot == "reg19" else root / "datadirs" / slot
            source = data / where.removeprefix("/data/")
            if source.is_file():
                shutil.copyfile(source, root / "nodes" / slot / "debug.log")
        return
    containers = set(gen.output("docker", "container", "ls", "-a", "--format", "{{.Names}}",
                                "--filter", f"label={gen.RUN}={state['run_id']}").split())

    def copy(slot):
        name = f"{project}-{slot}"
        volume = name + "-data"
        on_loop = state.get("workload") and slot == "reg19"
        if volume not in volumes and not on_loop:
            return
        dest = Path(state["run_dir"]) / "nodes" / slot / "debug.log"
        if name in containers:
            result = subprocess.run(["docker", "cp", f"{name}:{where}", str(dest)],
                                    capture_output=True, text=True)
            if result.returncode == 0:
                return
            if "Could not find the file" in result.stderr:
                return
        if on_loop:
            source = Path(state["run_dir"]) / "disk-data" / where.removeprefix("/data/")
            if source.is_file():
                shutil.copyfile(source, dest)
            return
        image = state["images"][state["runs"].get(slot, "dashd")]
        headroom()
        with dest.open("wb") as out:
            docker("run", "--rm", "--pull=never", "--network=none", *tags, "--entrypoint", "sh",
                   "-v", f"{volume}:/data:ro", image, "-c",
                   'if [ -f "$1" ]; then cat "$1"; fi', "sh", where, stdout=out)

    with ThreadPoolExecutor(max_workers=6) as pool:
        list(pool.map(copy, (*state["slots"], gen.MIXER)))


def payload_pids(pgid, run_id):
    marker = f"O12B_RUN_ID={run_id}".encode()
    found = []
    for entry in Path("/proc").iterdir():
        if not entry.name.isdigit():
            continue
        pid = int(entry.name)
        try:
            if os.getpgid(pid) != pgid:
                continue
            stat = (entry / "stat").read_text()
            state_char = stat[stat.rfind(")") + 2]
            if state_char == "Z":
                continue
            env = (entry / "environ").read_bytes().split(b"\0")
            if marker in env:
                found.append(pid)
        except (OSError, IndexError, ValueError):
            continue
    return found


def stop_payload(state):
    if state.get("label_only"):
        return
    pgid_path = Path(state["run_dir"]) / "payload.pgid"
    if not pgid_path.is_file():
        return
    try:
        pgid = int(pgid_path.read_text().strip())
    except (OSError, ValueError):
        pgid_path.unlink(missing_ok=True)
        return
    if pgid > 1 and pgid != os.getpgrp() and payload_pids(pgid, state["run_id"]):
        try:
            os.killpg(pgid, signal.SIGTERM)
        except ProcessLookupError:
            pass
        grace = float(os.environ.get("O12B_PAYLOAD_TERM_GRACE", "20"))
        deadline = time.monotonic() + grace
        while time.monotonic() < deadline and payload_pids(pgid, state["run_id"]):
            time.sleep(0.1)
        if payload_pids(pgid, state["run_id"]):
            try:
                os.killpg(pgid, signal.SIGKILL)
            except ProcessLookupError:
                pass
            kill_deadline = time.monotonic() + 10
            while time.monotonic() < kill_deadline and payload_pids(pgid, state["run_id"]):
                time.sleep(0.1)
    pgid_path.unlink(missing_ok=True)


def unlink_credentials(state):
    if state.get("label_only"):
        return
    directory = Path(state["run_dir"])
    for slot in (*state["slots"], gen.MIXER):
        (directory / "nodes" / slot / "dash.conf").unlink(missing_ok=True)
    for name in ("rpc.cookie", "run-seed", "observations/watch.events", "payload.pgid"):
        (directory / name).unlink(missing_ok=True)


def halt(state):
    """Stops a failed run's containers and leaves everything else, so that the run can be examined and carried on."""
    stop_payload(state)
    stops = [(STEP_TIMEOUT, [*state["slots"], gen.MIXER])]
    if state.get("harness"):
        stops.append((10, ["harness"]))  # its main process ignores the stop signal
    failed = None
    for timeout, slots in stops:
        try:
            gen.output("docker", "stop", "-t", str(timeout), *(f"{state['project']}-{slot}" for slot in slots))
        except subprocess.CalledProcessError as exc:
            failed = failed or exc
    try:
        copy_logs(state, set())
    except OSError as exc:
        print(f"debug logs not copied: {exc}", file=sys.stderr)
    if failed:
        raise failed
    print(f"stopped and kept: {state['run_dir']}; down.sh --force --run-dir removes it", flush=True)


def down(state, force):
    current = inventory(state)
    subnet = state["subnet"]
    if not force:
        print(json.dumps({"directory": state["run_dir"], "objects": current, "route": route_for(subnet)}))
        return
    directory = Path(state["run_dir"])
    label_only = state.get("label_only", False)
    log_error = None
    rule_error = None
    teardown_error = None
    try:
        stop_payload(state)
        if not label_only:
            try:
                if current["volume"] or state.get("soak"):
                    copy_logs(state, set(current["volume"]))
            except (ValueError, OSError, subprocess.SubprocessError) as exc:
                log_error = exc
            if state.get("workload") and current["container"] and (directory / "partition-active").exists():
                import chaos
                try:
                    chaos.clear_partition(state)
                except (ValueError, OSError, subprocess.SubprocessError) as exc:
                    rule_error = exc
            if any(current[k] for k in ("container", "network", "volume")):
                profile = ["--profile", "rehearsal"] if state.get("harness") else []
                subprocess.run(["docker", "compose", "-p", state["project"], "-f", str(directory / "compose.yaml"),
                                *profile, "down", "-v", "--remove-orphans", "-t", "120"], check=False)
        for kind in KINDS:
            ids = objects(kind, f"{gen.RUN}={state['run_id']}")
            if ids:
                force_args = ["-f"] if kind == "container" else []
                subprocess.run(["docker", kind, "rm", *force_args, *ids], check=False)
        for line in route_for(subnet).splitlines():
            fields = line.split()
            if fields[0] == subnet and "dev" in fields and fields[fields.index("dev") + 1] == state["bridge"]:
                subprocess.run(["sudo", "-n", "ip", "route", "del", subnet, "dev", state["bridge"]], check=True)
        if not label_only and state.get("workload"):
            remove_disk(state)
            for name in ("skew.json", "partition-active"):
                (directory / name).unlink(missing_ok=True)
    except Exception as exc:
        teardown_error = exc
    finally:
        unlink_credentials(state)
    if teardown_error is not None:
        try:
            verify(state)
        except Exception:
            pass
        raise teardown_error
    verify(state)
    if log_error:
        raise ValueError(f"could not archive debug logs: {log_error}")
    if rule_error:
        raise ValueError(f"partition cleanup failed before container removal: {rule_error}")


def main():
    parser = argparse.ArgumentParser()
    commands = parser.add_subparsers(dest="action", required=True)
    commands.add_parser("headroom")
    commands.add_parser("preflight").add_argument("--subnet", required=True)
    for cmd in ("build", "peering", "verify", "halt"):
        commands.add_parser(cmd).add_argument("--run-dir", type=Path, required=True)
    stop = commands.add_parser("down")
    stop.add_argument("--force", action="store_true")
    selector = stop.add_mutually_exclusive_group(required=True)
    selector.add_argument("--run-dir", type=Path)
    selector.add_argument("--subnet")
    args = parser.parse_args()
    if args.action == "headroom":
        headroom()
    elif args.action == "preflight":
        preflight(args.subnet)
    elif args.action == "down":
        if args.run_dir:
            down(state_at(args.run_dir), args.force)
        else:
            subnet = str(gen.network(args.subnet))
            runs = subnet_runs(subnet)
            for state in runs:
                down(state, args.force)
            if not runs:
                route = route_for(subnet)
                print(f"no labelled objects on {subnet}; route={route!r}")
                if args.force and route:
                    raise ValueError("route has no owning run")
    else:
        {"build": build, "peering": check_peering, "verify": verify, "halt": halt}[args.action](state_at(args.run_dir))


if __name__ == "__main__":
    try:
        main()
    except (ValueError, OSError, KeyError, subprocess.SubprocessError) as exc:
        sys.exit(gen.refusal(exc))
