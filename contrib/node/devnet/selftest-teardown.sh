#!/usr/bin/env bash
set -euo pipefail
here=$(cd -- "$(dirname -- "$0")" && pwd)
exec python3 -I -B - "$here" "$@" <<'PY'
import argparse
import json
import os
from pathlib import Path
import signal
import subprocess
import sys
import time

here = Path(sys.argv.pop(1))
p = argparse.ArgumentParser(description="Exercise termination and recovery using the full devnet plan")
p.add_argument("--subnet", default=os.environ.get("DEVNET_SUBNET"))
p.add_argument("--plan", type=Path, required=True)
p.add_argument("--dashd", type=Path, required=True)
p.add_argument("--harness-tree", type=Path, required=True)
p.add_argument("--run-dir", type=Path, required=True)
p.add_argument("--cases", help="comma-separated case names to run (default: all)")
args = p.parse_args()
selected = set(args.cases.split(",")) if args.cases else None
slots = json.loads(args.plan.read_text())["slots"]
if len(slots) != 33 or any(s["runs"] != "dashd" for s in slots):
    p.error("expected the full 33-slot dashd devnet plan")
if not args.subnet:
    p.error("subnet is required")
args.run_dir.mkdir(parents=True, mode=0o700, exist_ok=True)
if any(args.run_dir.iterdir()):
    p.error("run directory must be empty")
up = [here / "up.sh", "--subnet", args.subnet, "--plan", args.plan, "--dashd", args.dashd,
      "--harness-tree", args.harness_tree]
down = [here / "down.sh", "--force", "--subnet", args.subnet]


def ensure(condition, reason):
    if not condition:
        raise RuntimeError(reason)


NEIGHBOURS = r"""
import json, os, sys
from pathlib import Path
sys.path.insert(0, sys.argv[1])
import chaos
import lifecycle as life
state = life.state_at(Path(os.environ["DEVNET_RUN_DIR"]))
fault = next(f for f in chaos.schedule(1, 48) if f.action == "kill")
name = state["project"] + "-" + fault.slot
before = {e["name"]: e for e in life.run_endpoints(state)}
ip = state["slots"][fault.slot]
planted = before[state["project"] + "-evo0"]
dev = life.namespace_device(planted)
life.in_namespace(planted, "ip", "neigh", "replace", ip, "lladdr", "02:00:00:00:00:01", "nud", "permanent", "dev", dev)
assert life.permanent_neighbours(planted, dev)[ip] == "02:00:00:00:00:01", "planted entry missing"
checks = chaos.Executor(state, fault).execute()
after = life.run_endpoints(state)
killed, = [e for e in after if e["name"] == name]
tables = {e["name"]: life.permanent_neighbours(e, life.namespace_device(e)) for e in after}
assert checks.get("neighbours_restarted") and checks.get("peers_recovered"), checks
assert killed["pid"] != before[name]["pid"], "slot was not restarted"
assert len(after) == len(before) == len(state["slots"]) + 1, (len(before), len(after))
assert all(tables[e["name"]] == life.expected_neighbours(after, e) for e in after), "entries differ from docker inspect"
assert all(t[ip] == killed["mac"] for n, t in tables.items() if n != name), "peers keep a stale MAC"
assert tables[planted["name"]][ip] != "02:00:00:00:00:01", "planted stale MAC survived"
print(json.dumps({"slot": fault.slot, "mac_before": before[name]["mac"], "mac_after": killed["mac"],
                  "containers": len(after), "checks": checks}))
sys.exit(3)
"""


WORKLOAD_SKEW = r"""
import os, signal, sys
from pathlib import Path
sys.path.insert(0, sys.argv[1])
import chaos
import lifecycle as life
import workload
signal.signal(signal.SIGTERM, workload.terminate)
state = life.state_at(Path(os.environ["DEVNET_RUN_DIR"]))
fault = next(f for f in chaos.schedule(1, 48) if f.action == "skew")
try:
    chaos.Executor(state, fault, hold=True).execute()
except workload.Terminated:
    sys.exit(143)
"""


def case(name, sig, expected, action=None, payload=None):
    if selected is not None and name not in selected:
        return
    directory = args.run_dir / name
    if payload is None:
        payload = [] if sig else ["--", "sh", "-c", 'test -s "$DEVNET_RUN_DIR/peering.json" && '
                                                     'docker exec "$COMPOSE_PROJECT_NAME-harness" test -x /usr/local/bin/mixnet-watch && exit 3']
        if action:
            payload = ["--", here / "chaos.py", action, "--hold-active"]
    with (args.run_dir / f"{name}.log").open("w") as log:
        proc = subprocess.Popen([*up, "--workload", "--run-dir", directory, *payload], stdout=log, stderr=log)
        try:
            if sig:
                deadline = time.monotonic() + 300
                phase = directory / "phase"
                while True:
                    ensure(proc.poll() is None and time.monotonic() < deadline, f"{name}: missed startup")
                    if action:
                        if phase.is_file() and phase.read_text().strip() == "active-" + action:
                            break
                    elif sig == signal.SIGKILL:
                        if phase.is_file() and phase.read_text().strip() == "compose-start":
                            state = json.loads((directory / "state.json").read_text())
                            present = subprocess.check_output(["docker", "ps", "-aq", "--filter",
                                                   f"label=org.dash.o12b.run={state['run_id']}"])
                            if present.strip():
                                break
                    elif phase.is_file() and phase.read_text().strip() == "rpc-wait":
                        break
                    time.sleep(0.05)
                proc.send_signal(sig)
            status = proc.wait(timeout=600)
            ensure(status == expected, f"{name}: expected {expected}, got {status}")
            if sig == signal.SIGKILL:
                state = json.loads((directory / "state.json").read_text())
                remaining = subprocess.check_output(["docker", "ps", "-aq", "--filter",
                                            f"label=org.dash.o12b.run={state['run_id']}"])
                ensure(bool(remaining.strip()), "SIGKILL left no containers")
                if name == "kill":
                    for kind in ("network", "volume", "image"):
                        found = subprocess.check_output(["docker", kind, "ls", "-q", "--filter",
                                                         f"label=org.dash.o12b.run={state['run_id']}"])
                        ensure(bool(found.strip()), f"SIGKILL left no labelled {kind}")
                    ensure(subprocess.run(["ip", "link", "show", state["bridge"]], capture_output=True).returncode == 0,
                           "SIGKILL left no bridge link")
                retry = subprocess.run([*up, "--run-dir", args.run_dir / "retry"],
                                       capture_output=True, text=True, timeout=300)
                ensure(retry.returncode == 2 and "down.sh --force --subnet" in retry.stderr,
                       f"second up.sh did not refuse leftovers: {retry.stderr}")
                subprocess.run(down, check=True, stdout=log, stderr=log)
                subprocess.run(down, check=True, stdout=log, stderr=log)
            subprocess.run([sys.executable, "-I", "-B", here / "lifecycle.py", "verify",
                            "--run-dir", directory], check=True)
            ensure(not (directory / "rpc.cookie").exists(), f"{name}: harness cookie remains")
            ensure(not list(directory.glob("nodes/*/dash.conf")), f"{name}: credentials remain")
        finally:
            if proc.poll() is None:
                proc.terminate()
                proc.wait(timeout=180)
            if (directory / "state.json").is_file():
                subprocess.run([here / "down.sh", "--force", "--run-dir", directory],
                               check=True, stdout=log, stderr=log)
    print(f"{name}: PASS (up.sh status {status})", flush=True)


case("term", signal.SIGTERM, 143)
case("int", signal.SIGINT, 130)
case("payload", None, 3)
case("kill", signal.SIGKILL, -signal.SIGKILL)
case("partition", signal.SIGKILL, -signal.SIGKILL, "partition")
case("diskfull", signal.SIGKILL, -signal.SIGKILL, "diskfull")
case("skew", signal.SIGTERM, 143, "skew")
case("workload-skew-kill", signal.SIGKILL, -signal.SIGKILL, "skew",
     payload=["--", sys.executable, "-I", "-B", "-c", WORKLOAD_SKEW, here])
case("neighbours", None, 3, payload=["--", sys.executable, "-I", "-B", "-c", NEIGHBOURS, here])
PY
