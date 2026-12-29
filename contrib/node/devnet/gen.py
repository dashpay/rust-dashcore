"""Generate the bridge, node configs and build contexts for a devnet RolePlan."""

import argparse
from decimal import Decimal
import hashlib
import ipaddress
import json
import os
from pathlib import Path
import re
import secrets
import shutil
import socket
import subprocess
import sys
import time
import tomllib
from urllib.parse import urlsplit
from urllib.request import Request, urlopen

HERE = Path(__file__).resolve().parent
RUN = "org.dash.o12b.run"
SUBNET = "org.dash.o12b.subnet"
DIRECTORY = "org.dash.o12b.directory"
P2P = 19799
RPC = 19798
MIXER = "mixer"
CONSENSUS = {"highsubsidyblocks": 200, "highsubsidyfactor": 1000, "minimumdifficultyblocks": 4096}
# Dash Core v24.0.2 src/llmq/params.h, CDevNetParams.
QUORUMS = [
    (1, "llmq_50_60", 50, 40, 30, 24, 10, 18, False, 24, False),
    (2, "llmq_400_60", 400, 300, 240, 288, 20, 28, False, 4, False),
    (3, "llmq_400_85", 400, 350, 340, 576, 20, 48, False, 4, False),
    (4, "llmq_100_67", 100, 80, 67, 24, 10, 18, False, 24, False),
    (5, "llmq_60_75", 60, 50, 45, 288, 42, 50, True, 32, False),
    (101, "llmq_devnet", 12, 7, 6, 24, 10, 18, False, 4, False),
    (105, "llmq_devnet_dip0024", 8, 6, 4, 48, 12, 20, True, 2, False),
    (107, "llmq_devnet_platform", 12, 9, 8, 24, 10, 18, False, 4, True),
]
CAPS = ("mn", "sig", "lock", "qdata", "gbt", "dkg", "gov", "cj")
RUST_MN = {"mn", "dkg"}
RUN_KINDS = ("rehearsal", "stage-a", "devnet-rehearsal", "soak")
PARAM_FIELDS = ("type", "name", "size", "min_size", "threshold", "dkg_interval",
                "mining_window_start", "mining_window_end", "rotation", "signing_active_quorum_count",
                "evo_only")

# Dash Core v24.0.2 src/netaddress.cpp, CNetAddr::IsValid/IsRoutable (IPv4).
CORE_CLASSES = {
    "RFC1918": ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16"),
    "RFC2544": ("198.18.0.0/15",),
    "RFC3927": ("169.254.0.0/16",),
    "RFC6598": ("100.64.0.0/10",),
    "RFC5737": ("192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24"),
    "local": ("0.0.0.0/8", "127.0.0.0/8"),
    "invalid": ("255.255.255.255/32",),
}


def network(spec):
    try:
        net = ipaddress.IPv4Network(spec)
        if net.prefixlen == 24:
            return net
    except (TypeError, ValueError):
        pass
    raise ValueError("subnet must be an IPv4 /24 network address")


def check_addresses(net):
    for kind, prefixes in CORE_CLASSES.items():
        for prefix in prefixes:
            if net.overlaps(ipaddress.IPv4Network(prefix)):
                raise ValueError(f"{net} overlaps Core's {kind} address class")
    for addr in net.hosts():
        if not addr.is_global or addr.is_reserved or addr.is_multicast:
            raise ValueError(f"{addr} is not global unicast")


def check_routes(net, routes, docker_subnets):
    for route in routes:
        dest = route.get("dst", "default")
        if dest not in ("default", "0.0.0.0/0") and net.overlaps(ipaddress.IPv4Network(dest)):
            raise ValueError(f"{net} overlaps host route {dest}")
    for dest in docker_subnets:
        other = ipaddress.ip_network(dest)
        if other.version == 4 and net.overlaps(other):
            raise ValueError(f"{net} overlaps Docker network {dest}")


def check_peers(net, lines):
    for line in lines.splitlines():
        peer, port = line.split()[-1].rsplit(":", 1)
        if peer != "*" and ipaddress.IPv4Address(peer) in net:
            raise ValueError(f"current peer {peer}:{port} is inside {net}")


def resolve4(name):
    return {entry[4][0] for entry in socket.getaddrinfo(name, None, socket.AF_INET)}


def resolve_hosts(net, names, resolver=resolve4):
    result = {}
    for name in sorted(set(names)):
        try:
            result[name] = sorted(set(resolver(name)))
        except OSError as exc:
            raise ValueError(f"cannot resolve needed IPv4 host {name}: {exc}") from exc
        if not result[name]:
            raise ValueError(f"cannot resolve needed IPv4 host {name}")
        for address in result[name]:
            if ipaddress.IPv4Address(address) in net:
                raise ValueError(f"needed host {name} resolves to {address} inside {net}")
    return result


def needed_hosts(args):
    names = args.needed_hosts.read_text().split() + args.needed_host
    urls = [os.environ.get("ANTHROPIC_BASE_URL")]
    config = Path.home() / ".codex/config.toml"
    if config.exists():
        with config.open("rb") as f:
            settings = tomllib.load(f)
        urls.append(settings.get("base_url"))
        urls.extend(p.get("base_url") for p in settings.get("model_providers", {}).values())
    for url in filter(None, urls):
        host = urlsplit(url).hostname
        if not host:
            raise ValueError("configured proxy URL has no hostname")
        names.append(host)
    return names


RETRY_FOR = 300
# What the Docker client says when a loaded engine did not answer it.
DOCKER_LOST = ("cannot connect to the docker daemon", "error during connect", "error reading from", "deadline exceeded",
               "i/o timeout", "unexpected eof")
# What it says when the command it repeats had already worked.
DOCKER_DONE = ("not connected to", "already exists in network")


def docker(run):
    """Runs a Docker command, again for some minutes while the engine does not answer."""
    until = time.monotonic() + RETRY_FOR
    again = False
    while True:
        try:
            return run()
        except subprocess.CalledProcessError as exc:
            said = str(exc.stderr or "").lower()
            if again and any(text in said for text in DOCKER_DONE):
                return ""
            if time.monotonic() > until or not any(text in said for text in DOCKER_LOST):
                raise
        again = True
        time.sleep(2)


def output(*args):
    def run():
        return subprocess.check_output(args, text=True, stderr=subprocess.PIPE).strip()
    return docker(run) if args[0] == "docker" else run()


def live_checks(net, args):
    resolved = resolve_hosts(net, needed_hosts(args))
    routes = json.loads(output("ip", "-j", "-4", "route", "show", "table", "all"))
    ids = output("docker", "network", "ls", "-q").split()
    nets = json.loads(output("docker", "network", "inspect", *ids)) if ids else []
    check_routes(net, routes, (c["Subnet"] for n in nets for c in n["IPAM"]["Config"] or []
                               if "Subnet" in c))
    check_peers(net, output("ss", "-H", "-tun4"))
    return resolved


def parse_slots(plan):
    if not isinstance(plan, dict) or type(plan.get("v")) is not int or plan["v"] != 1:
        raise ValueError("expected RolePlan v1")
    if plan.get("context") != "devnet":
        raise ValueError("expected devnet context")
    records = plan.get("slots")
    if not isinstance(records, list) or not 1 <= len(records) <= 245:
        raise ValueError("slots must fit in .10 through .254")
    slots = {}
    for record in records:
        slot, runs = record["slot"], record["runs"]
        if not re.fullmatch(r"node0|(?:reg|evo)(?:0|[1-9][0-9]*)", slot) or slot in slots:
            raise ValueError(f"invalid or repeated slot {slot!r}")
        if runs not in ("dashd", "rust"):
            raise ValueError(f"unknown implementation for {slot}")
        slots[slot] = runs
    if next(iter(slots)) != "node0":
        raise ValueError("first slot must be node0")
    return slots


def check_roles(plan):
    caps = plan.get("caps")
    if not isinstance(caps, list) or any(c not in CAPS for c in caps) or len(set(caps)) != len(caps):
        raise ValueError(f"caps must be distinct names from {','.join(CAPS)}")
    rust_mn = RUST_MN <= set(caps)
    for record in plan["slots"]:
        slot, runs = record["slot"], record["runs"]
        if record.get("label") not in ("dashd", "rust"):
            raise ValueError(f"{slot}: unknown label {record.get('label')!r}")
        if record.get("twin") is not False:
            raise ValueError(f"{slot}: a devnet slot has no CoreTwin")
        if runs == "rust" and slot == "node0":
            raise ValueError("node0 runs dashd on a devnet")
        if runs == "rust" and not rust_mn:
            raise ValueError(f"{slot} runs rdashd, but a devnet Rust masternode needs caps mn and dkg")
        if rust_mn and record.get("label") != runs:
            raise ValueError(f"{slot} is labelled {record.get('label')} but runs {runs}; with mn and dkg"
                             " every slot runs its label")
    return caps


def canonical_plan(tree, plan):
    caps = [c for c in CAPS if c in check_roles(plan)]
    binary = tree / "target/debug/mixnet-plan"
    if not binary.is_file():
        raise ValueError(f"build mixnet-plan in the harness tree: {tree}")
    canonical = json.loads(output(str(binary), "--preset", str(plan.get("preset")),
                                  "--caps", ",".join(caps) or "none", "--context", "devnet"))
    if {**plan, "caps": caps} != canonical:
        raise ValueError(f"the plan differs from mixnet-plan's roles for preset {plan.get('preset')}"
                         f" and caps {','.join(caps) or 'none'}")
    return canonical


def run_kind(plan, slots):
    kinds = plan.get("run_kinds")
    if not isinstance(kinds, list) or any(k not in RUN_KINDS for k in kinds):
        raise ValueError(f"run_kinds must be a list of {','.join(RUN_KINDS)}")
    kind = "soak" if "rust" in slots.values() else "devnet-rehearsal"
    if kind not in kinds:
        raise ValueError(f"the plan does not admit run kind {kind}")
    return kind


def rdashd_version(rdashd):
    first = output(str(rdashd), "-version").splitlines()[0]
    if " version " not in first:
        raise ValueError("cannot read the rdashd version")
    return first.rsplit(" ", 1)[1]


def sha(path):
    with path.open("rb") as f:
        return hashlib.file_digest(f, "sha256").hexdigest()


def read_pins(pin):
    return {name: checksum for checksum, name in map(str.split, pin.read_text().splitlines())}


def release_pin(dashd):
    """The pin file for this dashd's release, and that release's version."""
    pins = sorted(HERE.glob("dashd-v*.sha256"))
    checksum = sha(dashd)
    pin = next((p for p in pins if read_pins(p)["bin/dashd"] == checksum), None)
    if pin is None:
        raise ValueError(f"dashd sha256 differs from the release pin in each of {[p.name for p in pins]}")
    return pin, pin.stem.removeprefix("dashd-v")


def check_core(dashd, pin):
    pins = read_pins(pin)
    cli = dashd.with_name("dash-cli")
    for name, path in (("dashd", dashd), ("dash-cli", cli)):
        if sha(path) != pins[f"bin/{name}"]:
            raise ValueError(f"{name} sha256 differs from the release pin")
    return pins["bin/dashd"]


def binaries(slots, dashd, rdashd, pin):
    core_hash = check_core(dashd, pin)
    result = {"dashd": {"dashd": dashd, "dash-cli": dashd.with_name("dash-cli")}}
    if ("rust" in slots.values()) != (rdashd is not None):
        raise ValueError("--rdashd is required exactly when a slot runs Rust")
    if rdashd:
        if sha(rdashd) == core_hash:
            raise ValueError("rdashd and dashd have the same sha256")
        rcli = Path(os.environ.get("RDASH_CLI", rdashd.with_name("rdash-cli")))
        if not rcli.is_file():
            raise ValueError("cannot find rdash-cli (RDASH_CLI)")
        result["rust"] = {"rdashd": rdashd, "rdash-cli": rcli}
    return result


def check_harness_glibc(program):
    versions = re.findall(r"\bGLIBC_(\d+(?:\.\d+)+)\b", output("readelf", "-WV", program))
    required = max((tuple(map(int, v.split("."))) for v in versions), default=())
    if required > (2, 39):
        version = ".".join(map(str, required))
        raise ValueError(f"{program.name} requires glibc {version}; pinned Noble provides 2.39")


def labels(state):
    return {RUN: state["run_id"], SUBNET: state["subnet"], DIRECTORY: state["run_dir"]}


def state_for(net, slots, name, run_dir, run_id, consensus=None, harness=None, workload=False, soak=False):
    consensus = CONSENSUS if consensus is None else consensus
    if consensus.keys() != CONSENSUS.keys() or any(type(v) != int or not 1 <= v <= 2147483647
                                                    for v in consensus.values()):
        raise ValueError("invalid devnet subsidy or difficulty settings")
    if workload and (not harness or "reg19" not in slots):
        raise ValueError("workload requires the full Core rehearsal")
    if soak and not workload:
        raise ValueError("soak requires workload")
    kinds = set(slots.values())
    if harness is not None:
        expected = {"git_head", "mixnet-watch", "mixnet-judge"}
        if set(harness) not in (expected, expected | {"dash-conformance"}) or not all(
                re.fullmatch(r"[a-f0-9]{40}" if k == "git_head" else r"[a-f0-9]{64}", v)
                for k, v in harness.items()) or "dashd" not in kinds or not kinds <= {"dashd", "rust"}:
            raise ValueError("invalid devnet harness provenance")
        kinds.add("harness")
    if not re.fullmatch(r"[a-zA-Z0-9_-]+", name):
        raise ValueError("invalid devnet name")
    if not re.fullmatch(r"[a-f0-9]{32}", run_id):
        raise ValueError("invalid run id")
    project = "o12b-devnet-" + run_id
    return {**({"soak": True} if soak else {}), **({"workload": True} if workload else {}), "run_id": run_id, "project": project, "network": project + "-net",
            "bridge": "o12b-" + run_id[:10], "subnet": str(net), "devnet_name": name,
            "run_dir": str(run_dir), "runs": slots, "consensus": consensus, "harness": harness,
            "slots": {slot: str(net[i]) for i, slot in enumerate(slots, 10)},
            "images": {k: f"{project}-{k}:run" for k in sorted(kinds)}}


def address(state, slot):
    """The slot's address; the workload's second wallet node is not a slot of the role plan."""
    return str(network(state["subnet"])[3]) if slot == MIXER else state["slots"][slot]


def config(state, slot, user, password):
    ip = address(state, slot)
    lines = [f"devnet={state['devnet_name']}", "[devnet]", *[f"{k}={v}" for k, v in state["consensus"].items()], "listen=1", f"bind={ip}:{P2P}",
             f"externalip={ip}:{P2P}", f"port={P2P}", f"rpcbind={ip}", f"rpcconnect={ip}",
             f"rpcallowip={state['subnet']}", f"rpcport={RPC}", f"rpcuser={user}",
             f"rpcpassword={password}", "dnsseed=0", "fixedseeds=0", "upnp=0", "natpmp=0",
             "listenonion=0", "dbcache=16", "par=1", "noconnect=1"]
    if state["harness"]:
        lines.extend(("txindex=1", "blockfilterindex=1", "peerblockfilters=1", "peerbloomfilters=1",
                      "deprecatedrpc=softforks", "debug=llmq", "debug=llmq-dkg", "debug=mnsync"))
    if state["harness"] and "dash-conformance" in state["harness"]:
        lines.extend(("statedigestlog=/data/digest.jsonl", "printtoconsole=1"))
    if state.get("workload"):
        lines.append("rpcbind=127.0.0.1")
        if slot in ("node0", MIXER):
            lines.append("enablecoinjoin=1")
    if slot != "node0":
        lines.extend(([] if slot == MIXER else ["disablewallet=1"]) + [f"addnode={state['slots']['node0']}:{P2P}"])
    return "\n".join(lines) + "\n"


def compose_for(state):
    tags = labels(state)
    net = network(state["subnet"])
    bridge = {"name": state["network"], "driver": "bridge", "internal": True, "labels": tags,
              "driver_opts": {"com.docker.network.bridge.name": state["bridge"]},
              "ipam": {"config": [{"subnet": str(net), "gateway": str(net[1])}]}}
    services, volumes = {}, {}
    runs = {**state["runs"], **({MIXER: "dashd"} if state.get("workload") else {})}
    for slot, kind in runs.items():
        volumes[slot] = {"name": f"{state['project']}-{slot}-data", "labels": tags}
        services[slot] = {"image": state["images"][kind], "pull_policy": "never",
                          "labels": tags, "container_name": f"{state['project']}-{slot}",
                          "networks": {"devnet": {"ipv4_address": address(state, slot)}},
                          "volumes": [f"{slot}:/data", {"type": "bind", "read_only": True,
                              "source": f"./nodes/{slot}/dash.conf", "target": "/etc/dash.conf"}]}
        if state.get("soak") or (state.get("workload") and slot == "reg19"):
            services[slot]["user"] = f"{os.getuid()}:{os.getgid()}"
            services[slot]["volumes"][0] = ("./disk-data:/data" if slot == "reg19"
                                            else f"./datadirs/{slot}:/data")
            del volumes[slot]
        if slot != "node0":
            services[slot]["depends_on"] = ["node0"]
        if slot == MIXER:
            services[slot]["profiles"] = ["rehearsal"]
    if state["harness"]:
        nodes_file = "watch-nodes.json" if "dash-conformance" in state["harness"] else "nodes.json"
        services["harness"] = {
            "image": state["images"]["harness"], "pull_policy": "never", "profiles": ["rehearsal"],
            "labels": tags, "container_name": state["project"] + "-harness",
            "user": f"{os.getuid()}:{os.getgid()}",
            "networks": {"devnet": {"ipv4_address": str(net[2])}},
            "volumes": [f"./{nodes_file}:/nodes.json:ro", "./rpc.cookie:/rpc.cookie:ro",
                        "./plan.json:/plan.json:ro", "./observations:/observations"],
        }
    return {"name": state["project"], "services": services, "networks": {"devnet": bridge},
            "volumes": volumes}


def write_json(path, data):
    path.write_text(json.dumps(data, indent=2) + "\n")


def write_nodes(path, config):
    tmp = path.with_suffix(".tmp")
    write_json(tmp, config)
    tmp.replace(path)
    if "release_dashd" in config.get("run", {}).get("binaries", {}):
        # The watcher's Run schema describes the daemons that actually ran.
        run = config["run"]
        bins = {k: v for k, v in run["binaries"].items() if k != "release_dashd"}
        write_json(path.with_name("watch-nodes.json"), {**config, "run": {**run, "binaries": bins}})


def stage_faketime(ctx):
    url = ("https://archive.ubuntu.com/ubuntu/pool/universe/f/faketime/"
           "libfaketime_0.9.10-2.1_amd64.deb")
    package = ctx / "libfaketime.deb"
    with urlopen(Request(url, headers={"User-Agent": "devnet-gen/1"}), timeout=30) as response, package.open("wb") as out:
        shutil.copyfileobj(response, out)
    if sha(package) != "25fc8987f1f700c58603f68edd93ac03a1b7dea35da1e84509f29f444d5b11e9":
        raise ValueError("libfaketime differs from the Noble package pin")
    subprocess.run(["dpkg-deb", "-x", package, ctx / "faketime"], check=True)


def clock_record():
    try:
        source = Path("/sys/devices/system/clocksource/clocksource0/current_clocksource").read_text().strip()
    except OSError:
        source = ""
    offset = None
    units = {"seconds": 1000, "s": 1000, "ms": 1, "us": Decimal("0.001"),
             "µs": Decimal("0.001"), "ns": Decimal("0.000001")}
    for cmd, label in ((["chronyc", "tracking"], "Last offset"),
                       (["timedatectl", "timesync-status", "--no-pager"], "Offset")):
        try:
            result = subprocess.run(cmd, check=True, text=True, capture_output=True, timeout=3,
                                    env={**os.environ, "LC_ALL": "C"})
        except (OSError, subprocess.SubprocessError):
            continue
        match = re.search(rf"^\s*{label}\s*:\s*([+-]?\d+(?:\.\d+)?)\s*(seconds|ms|us|µs|ns|s)\s*$",
                          result.stdout, re.MULTILINE)
        if match and "not synchronised" not in result.stdout.lower():
            offset = round(Decimal(match[1]) * units[match[2]])
            break
    return {"source": source or "unavailable", "offset_ms": offset}


def generate(args):
    net = network(args.subnet)
    check_addresses(net)
    plan = json.loads(args.plan.read_text())
    slots = parse_slots(plan)
    check_roles(plan)
    pin, version = release_pin(args.dashd)
    bins = binaries(slots, args.dashd, args.rdashd, pin)
    digest_dashd = getattr(args, "digest_dashd", None)
    harness_tree = getattr(args, "harness_tree", None) or (HERE.parents[2] if digest_dashd else None)
    for program in bins.get("rust", {}).values():
        check_harness_glibc(program)
    resolved = live_checks(net, args)
    dest = args.run_dir.resolve()
    harness = None
    if harness_tree:
        tree = harness_tree.resolve()
        bins["harness"] = {n: tree / "target/debug" / n for n in ("mixnet-watch", "mixnet-judge")}
        if digest_dashd:
            bins["harness"]["dash-conformance"] = tree / "target/debug/dash-conformance"
        for binary in bins["harness"].values():
            check_harness_glibc(binary)
        harness = {n: sha(binary) for n, binary in bins["harness"].items()}
        harness["git_head"] = output("git", "-C", tree, "rev-parse", "HEAD")
        if plan.get("preset") != "devnet":
            raise ValueError("expected the devnet preset plan")
        plan = canonical_plan(tree, plan)
        run_as = run_kind(plan, slots)
    consensus = {k: getattr(args, k, v) for k, v in CONSENSUS.items()}
    state = state_for(net, slots, args.devnet_name, dest,
                      os.environ.get("O12B_RUN_ID", secrets.token_hex(16)), consensus, harness, getattr(args, "workload", False),
                      getattr(args, "soak", False))
    dest.mkdir(mode=0o700, parents=True, exist_ok=True)
    if any(dest.iterdir()):
        raise ValueError(f"run directory is not empty: {dest}")
    dest.chmod(0o700)
    with (dest / "state.json").open("x") as f:
        json.dump(state, f, indent=2)
        f.write("\n")
    write_json(dest / "needed-hosts.resolved.json", resolved)
    if state.get("soak"):
        (dest / "datadirs").mkdir(mode=0o700)
        for slot in (*slots, MIXER):
            if slot != "reg19":
                (dest / "datadirs" / slot).mkdir(mode=0o700)
    write_json(dest / "compose.yaml", compose_for(state))
    for kind, programs in bins.items():
        ctx = dest / "build" / kind
        ctx.mkdir(parents=True)
        daemon = next(iter(programs))
        shutil.copyfile(HERE / ("Dockerfile.harness" if kind == "harness" else f"Dockerfile.{daemon}"), ctx / "Dockerfile")
        for target, src in programs.items():
            shutil.copyfile(src, ctx / target)
        if kind == "harness" and any(sha(ctx / n) != harness[n] for n in programs):
            raise ValueError("harness binary changed during staging")
        if kind == "harness":
            if digest_dashd:
                with (ctx / "Dockerfile").open("a") as recipe:
                    recipe.write("COPY --chmod=0555 dash-conformance /usr/local/bin/\n")
                (ctx / "dash-conformance").chmod(0o555)
            if state.get("soak"):
                (ctx / "mixnet-judge").chmod(0o500)
            cli = dest / "build/dashd/dash-cli" if digest_dashd else bins["dashd"]["dash-cli"]
            shutil.copyfile(cli, ctx / "dash-cli")
            if "rust" in bins:
                shutil.copyfile(bins["rust"]["rdash-cli"], ctx / "rdash-cli")
        if kind != "harness":
            (ctx / "faketime").mkdir()
            if state.get("workload"):
                stage_faketime(ctx)
            (ctx / ("rdash-cli" if kind == "rust" else "dash-cli")).chmod(0o700)
        if kind == "dashd":
            release_hash = check_core(ctx / daemon, pin)
            if digest_dashd:
                shutil.copyfile(digest_dashd, ctx / "dashd")
                shutil.copyfile(digest_dashd.with_name("dash-cli"), ctx / "dash-cli")
    user, password = secrets.token_hex(12), secrets.token_hex(32)
    if harness:
        write_json(dest / "plan.json", plan)
        (dest / "observations").mkdir(mode=0o700)
        (dest / "rpc.cookie").write_text(f"{user}:{password}")
        (dest / "rpc.cookie").chmod(0o600)
        rust = None
        if args.rdashd:
            staged = dest / "build/rust/rdashd"
            staged.chmod(0o755)
            rust = {"sha256": sha(staged), "version": rdashd_version(staged)}
        write_nodes(dest / "nodes.json", {
            "v": 1, "run_id": state["run_id"], **({"external_paging": True} if state.get("soak") else {}), "run": {
                "run_kind": run_as, "context": "devnet", "preset": plan["preset"],
                "caps": plan["caps"], "host": {"nproc": len(os.sched_getaffinity(0)),
                    "mem": os.sysconf("SC_PAGE_SIZE") * os.sysconf("SC_PHYS_PAGES"),
                    "disk": shutil.disk_usage(dest).total}, "clock": clock_record(),
                "binaries": {"dashd": {"sha256": sha(dest / "build/dashd/dashd"), "version": version}, "rdashd": rust,
                             **({"release_dashd": {"sha256": release_hash, "version": version}} if digest_dashd else {})}},
            "nodes": [{"slot": s, "runs": slots[s], "rpc": f"{ip}:{RPC}", "cookie": "/rpc.cookie",
                       "chainlocks": slots[s] == "dashd", "chaintips": True} for s, ip in state["slots"].items()],
            "llmq_params": [dict(zip(PARAM_FIELDS, q, strict=True)) for q in QUORUMS], "coinbase": {}})
    for slot in (*slots, *([MIXER] if state.get("workload") else [])):
        directory = dest / "nodes" / slot
        directory.mkdir(parents=True)
        conf = directory / "dash.conf"
        conf.write_text(config(state, slot, user, password))
        conf.chmod(0o444)


class ArgumentParser(argparse.ArgumentParser):
    def error(self, message):
        self.exit(2, f"refused: {message}\n")


def main():
    p = ArgumentParser()
    p.add_argument("--subnet", default=os.environ.get("DEVNET_SUBNET"))
    p.add_argument("--plan", type=Path, required=True)
    p.add_argument("--dashd", type=Path, required=True)
    p.add_argument("--digest-dashd", type=Path, help="record state hashes with this patched Core build")
    p.add_argument("--rdashd", type=Path)
    p.add_argument("--harness-tree", type=Path)
    for flag, key in zip(("--high-subsidy-blocks", "--high-subsidy-factor", "--minimum-difficulty-blocks"),
                         CONSENSUS, strict=True):
        p.add_argument(flag, dest=key, type=int, default=CONSENSUS[key])
    p.add_argument("--soak", action="store_true")
    p.add_argument("--workload", action="store_true")
    p.add_argument("--devnet-name", default="o12b")
    p.add_argument("--run-dir", type=Path, required=True)
    p.add_argument("--needed-hosts", type=Path, default=HERE / "needed-hosts.txt")
    p.add_argument("--needed-host", action="append", default=[])
    try:
        generate(p.parse_args())
    except (OSError, ValueError, KeyError, TypeError, subprocess.SubprocessError) as exc:
        sys.exit(refusal(exc))


def refusal(exc):
    print("refused:", " ".join(str(exc).splitlines()), file=sys.stderr)
    return 2


if __name__ == "__main__":
    main()
