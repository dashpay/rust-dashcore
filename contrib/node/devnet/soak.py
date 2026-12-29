"""Run a devnet soak in a transient user service."""
import argparse
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
import hashlib
import json
import math
import os
from pathlib import Path
import re
import shlex
import shutil
import signal
import subprocess
import sys
import tempfile
import threading
import time
import uuid

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import gen
import lifecycle
import workload

TREE = HERE.parents[2]
BIN = TREE / "target/debug"
STILL_RUNNING = 75  # up.sh could not stop the containers of a run it keeps
HOUR = 3600
RECORDS = "digest.jsonl"
# No node of a soak runs coinstatsindex, so no record holds these.
COIN_STATISTICS = "uncovered (never passed): C.s.muhash, C.s.txouts, C.s.amount, C.s.unspendable, C.s.bi, C.s.stats"
USAGE = """
Build mixnet-plan, mixnet-judge and mixnet-watch in this checkout's target/debug.
Set DASHD_PATH to a dashd release pinned by a dashd-v*.sha256 file here (with
dash-cli alongside it) and
DEVNET_SUBNET to an unused, routable /24 accepted by gen.py. On the build host run:

  contrib/node/devnet/soak.sh --dashd "$DASHD_PATH" --preset devnet --days 0.25 --report-every 2

This Core-only devnet-rehearsal schedules three two-hour reports. The duration
includes bootstrap. The two-week mixed soak belongs on the separate VM. With
--rdashd, RDASHD_MN_CAPS defaults to mn,dkg and must actually enable Rust slots.
DEVNET_ENTER, when set, is a command prefix that runs the service beside another
Docker engine, in its network and mount namespaces.
systemctl --user stop UNIT requests teardown. Each period-N/report.md and
PAGE-N.json stays in the printed run directory. After a page, or in
a run that records state, devnet/datadirs also retains the slots, including
reg19's detached ext4 image. Such a run ends with a comparison of node0's state
records with those of every other slot but the mixer, which runs the release
dashd; the last report has the result. When the workload itself fails, the
containers are stopped and kept with their data and configuration, so that the
run can be examined and carried on; down.sh --force --run-dir removes them.
Pages record the observation height, daemon SHA-256 hashes, and slot when
supplied by the judge.
Watcher metric pages are raised within seconds of detection, once per kind and height.
Page commands receive the path as their final argument and have a one-minute timeout.
A null clock offset means no measurement was available.
"""


def read(path, default=None):
    try:
        return json.loads(path.read_bytes())
    except FileNotFoundError:
        return default


def arguments(argv):
    parser = argparse.ArgumentParser(prog="soak.sh", epilog=USAGE,
                                     formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--dashd", type=Path, required=True)
    parser.add_argument("--digest-dashd", type=Path, help="patched dashd for state-hash recording")
    parser.add_argument("--rdashd", type=Path)
    parser.add_argument("--preset", choices=["devnet"], required=True)
    parser.add_argument("--days", type=float, required=True)
    parser.add_argument("--report-every", type=float, default=24, metavar="HOURS")
    parser.add_argument("--run-dir", type=Path, help="new directory for this run")
    parser.add_argument("--subnet", default=os.environ.get("DEVNET_SUBNET"))
    parser.add_argument("--page-cmd", help="executable with optional arguments; receives the page path")
    args = parser.parse_args(argv)
    seconds = args.days * 24 * HOUR
    max_blocks = 2**31 - 1 - workload.SUPERBLOCK - workload.MARGIN
    if not math.isfinite(seconds) or not workload.SPACING <= seconds <= max_blocks * workload.SPACING:
        parser.error("days must allow at least one block and fit the devnet height limit")
    if not math.isfinite(args.report_every * HOUR) or args.report_every * HOUR < 1:
        parser.error("report period must be at least one second")
    gen.check_addresses(gen.network(args.subnet))
    for path in (args.dashd, args.rdashd, args.digest_dashd):
        if path is not None and not (path.is_file() and os.access(path, os.X_OK)):
            parser.error(f"expected an executable at {path}")
    if args.page_cmd is not None and not shlex.split(args.page_cmd):
        parser.error("empty page command")
    return args


def require_headroom():
    if not lifecycle.has_headroom(lifecycle.SOAK_FREE_GIB):
        raise ValueError(f"need {lifecycle.SOAK_FREE_GIB} GiB free on /work and load5 below 300")


def launch(args):
    require_headroom()
    caps = os.environ.get("RDASHD_MN_CAPS", "mn,dkg") if args.rdashd else "none"
    plan = json.loads(gen.output(BIN / "mixnet-plan", "--preset", args.preset, "--caps", caps,
                                 "--context", "devnet"))
    kind = gen.run_kind(plan, gen.parse_slots(plan))
    if (kind == "soak") != bool(args.rdashd):
        raise ValueError("--rdashd requires a plan with Rust slots (mn,dkg)")
    root = (args.run_dir or Path("/work/scratch") / f"o12b-soak-{uuid.uuid4().hex}").resolve()
    root.mkdir(mode=0o700)
    gen.write_json(root / "plan.json", plan)
    config = {"days": args.days, "report_hours": args.report_every, "subnet": args.subnet,
              "dashd": str(args.dashd.resolve()), "run_kind": kind,
              "rdashd": str(args.rdashd.resolve()) if args.rdashd else None,
              "page_cmd": shlex.split(args.page_cmd) if args.page_cmd else []}
    config["hashes"] = {name: gen.sha(path) for name, path in (("dashd", args.dashd), ("rdashd", args.rdashd))
                        if path}
    if args.digest_dashd:
        config["digest_dashd"] = str(args.digest_dashd.resolve())
        config["hashes"]["release_dashd"] = config["hashes"]["dashd"]
        config["hashes"]["dashd"] = gen.sha(args.digest_dashd)
    gen.write_json(root / "soak.json", config)
    unit = "o12b-soak-" + hashlib.sha256(os.fsencode(root)).hexdigest()[:20]
    env = [f"--setenv={name}" for name in ("PATH", "RDASH_CLI", "ANTHROPIC_BASE_URL") if name in os.environ]
    enter = shlex.split(os.environ.get("DEVNET_ENTER", ""))
    subprocess.run(["systemd-run", "--user", "--collect", f"--unit={unit}",
                    f"--property=RuntimeMaxSec={math.ceil(args.days * 24 * HOUR) + 24 * HOUR}",
                    f"--working-directory={Path.cwd()}", "--property=KillMode=mixed", "--property=TimeoutStopSec=infinity",
                    *env, *enter, sys.executable, "-I", "-B", __file__, "_service", root], check=True)
    print(f"{unit}.service {root}", flush=True)


def copy_records(data, slot, dest):
    """Copies a stopped slot's state records, without the line a killed node left unfinished."""
    image, mounted = data / f"{slot}.ext4", data.with_name("disk-data")
    if slot == "reg19" and mounted.is_mount():
        data, slot = mounted.parent, mounted.name  # a run that failed keeps its disk mounted
    if image.exists():
        records = subprocess.run(["debugfs", "-R", f"cat /{RECORDS}", image], check=True, capture_output=True).stdout
    else:
        records = (data / slot / RECORDS).read_bytes()
    complete = records[:records.rfind(b"\n") + 1]
    if not complete:
        raise ValueError("no state records")
    dest.write_bytes(complete)


def compare_records(tool, reference, other, height):
    """Compares two slots' records. They must be equal from the genesis block to `height`."""
    result = subprocess.run([tool, "digest", "compare", "--no-dump", "--to", str(height), reference, other],
                            capture_output=True, text=True)
    lines = result.stdout.splitlines()
    mismatch = re.search(r"^first mismatch at height (\d+) .*", result.stdout, re.M)
    if result.returncode == 1 and mismatch and ": gap: " in mismatch[0]:
        return {"incomplete": mismatch[0]}
    if result.returncode == 1 and mismatch:
        return {"mismatch": {"height": int(mismatch[1]), "detail": mismatch[0]}}
    compared = re.search(r"heights (\d+)\.\.=(\d+)", lines[0]) if lines else None
    gaps = [line for line in lines[1:] if not line.startswith((" ", "coverage ")) and line != COIN_STATISTICS]
    if result.returncode not in (0, 3) or not compared or gaps:
        reason = gaps or (result.stderr.strip() or f"compare exited {result.returncode}").splitlines()[-1:]
        return {"incomplete": reason[0]}
    first, last = map(int, compared.groups())
    if (first, last) != (0, height):
        return {"incomplete": f"heights {first} to {last} of 0 to {height}"}
    return {"equal": last}


class PeriodLog:
    """Read complete log lines through the last watermark, carrying the next period's context."""

    def __init__(self):
        self.offset = 0
        self.context = {}
        self.height = None
        self.saw_run = False

    def snapshot(self, obs, dest):
        try:
            stream = obs.open("rb")
        except FileNotFoundError:
            return None
        with stream, dest.open("wb") as out:
            for raw in sorted(self.context.values(), key=lambda b: json.loads(b)["seq"]):
                out.write(raw)
            context = dict(self.context)
            stream.seek(self.offset)
            limit = os.fstat(stream.fileno()).st_size
            first = self.height
            last = None
            sealed = 0
            while stream.tell() < limit:
                raw = stream.readline(limit - stream.tell())
                if not raw.endswith(b"\n"):
                    break
                record = json.loads(raw)
                out.write(raw)
                kind = record["kind"]
                if kind == "Run":
                    self.saw_run = True
                if kind in ("Run", "LlmqParams", "Binding", "DkgPacing", "DkgPacingStop"):
                    key = (kind, record.get("type"), record.get("slot"))
                    if kind in ("DkgPacing", "DkgPacingStop"):
                        key = record["seq"]
                    context[key] = raw
                if kind == "Block":
                    context["block"] = raw
                if kind == "Watermark":
                    last = record["height"]
                    if first is None:
                        first = last
                    context["watermark"] = raw
                    self.context = context.copy()
                    self.offset = stream.tell()
                    self.height = last
                    sealed = out.tell()
            out.truncate(sealed)
            return (first, last) if last is not None and first != last else None


class Reports:
    def __init__(self, root, config):
        self.root = root
        self.net = root / "devnet"
        self.config = config
        self.log = PeriodLog()
        self.report_count = self.page_count = 0
        self.errors = set()
        self.paged = set()
        self.marks = set()
        self.period_errors = []
        self.action_count = self.skip_count = self.lag_count = 0
        self.tallies = {}
        self.cached = {}
        self.wall_start = datetime.now(timezone.utc).timestamp()

    def snapshot_json(self, name):
        path = self.net / name
        try:
            st = path.stat()
        except FileNotFoundError:
            return {}
        version = (st.st_ino, st.st_mtime_ns, st.st_size)
        if name not in self.cached or self.cached[name][0] != version:
            try:
                data = read(path)
                if not isinstance(data, dict):
                    raise ValueError("expected a JSON object")
                self.cached[name] = version, data
            except (OSError, ValueError):
                self.cached[name] = version, {}
                self.error(f"unreadable {name}", self.log.height)
        return self.cached[name][1]

    def hashes(self):
        binaries = self.snapshot_json("nodes.json").get("run", {}).get("binaries", {})
        return {key: binary["sha256"] for key, binary in binaries.items() if binary} or self.config.get("hashes", {})

    def page(self, kind, height=None, slot=None):
        self.page_count += 1
        path = self.root / f"PAGE-{self.page_count}.json"
        tmp = path.with_suffix(".tmp")
        gen.write_json(tmp, {"kind": kind, "height": height if height is not None and height >= 0 else None,
                             "hashes": self.hashes(), "slot": slot})
        tmp.replace(path)
        print(f"page {path}", flush=True)
        if self.config["page_cmd"]:
            try:
                subprocess.run([*self.config["page_cmd"], path], check=True, timeout=60)
            except (OSError, subprocess.SubprocessError):
                self.period_errors.append("page command failed")
                self.errors.add(("page command", self.page_count))

    def metric_page(self, kind, height, detail):
        if (kind, height) in self.paged:
            return
        self.paged.add((kind, height))
        slots = read(self.net / "state.json", {}).get("slots", {})
        self.page(kind, height, detail if detail in slots else None)

    def poll_marks(self):
        found = []
        for path in (self.net / "observations").glob("MARK-*.json"):
            if path.name in self.marks:
                continue
            self.marks.add(path.name)
            try:
                mark = read(path)
                found.append((int(mark["seq"]), int(mark["height"]), str(mark["kind"]), mark["detail"]))
            except (OSError, ValueError, KeyError, TypeError):
                self.error("unreadable watcher page marker", self.log.height)
        for _, height, kind, detail in sorted(found):
            self.metric_page(kind, height, detail)

    def error(self, source, height, *, period=False):
        key = (source, self.report_count) if period else source
        if key not in self.errors:
            self.errors.add(key)
            self.period_errors.append(source)
            self.page("harness-error", height)

    def inspect(self, stopping=False):
        self.poll_marks()
        work = self.snapshot_json("workload.json")
        for source, data in (("bootstrap", self.snapshot_json("bootstrap.json")), ("workload", work)):
            if data.get("error") and not (stopping and data["error"].startswith("terminated by signal ")):
                self.error(f"{source}.json error", work.get("tip", data.get("scanned_through", self.log.height)))
        if stopping and work.get("relay_wait"):
            self.error("a slot was still behind when the run ended", work["relay_wait"]["height"])
        status = self.net / "observations/watch.exit"
        expected = ("", "0", "143") if stopping else ("", "0")
        if status.exists() and status.read_text().strip() not in expected:
            self.error("watcher nonzero exit", work.get("tip", self.log.height))
        return work

    def headroom(self):
        marker = self.root / "chaos-paused-load"
        if lifecycle.has_headroom(lifecycle.SOAK_FREE_GIB):
            marker.unlink(missing_ok=True)
        else:
            marker.touch()

    def compare_states(self):
        # The run can end before the others have node0's last block, but not before they have the one below.
        height = self.log.height and self.log.height - 1
        slots = [slot for slot in self.snapshot_json("state.json").get("slots", {}) if slot != gen.MIXER]
        if height is None or "node0" not in slots:
            self.error("no blocks to compare state records of", height)
            return {}
        with tempfile.TemporaryDirectory(dir=self.root) as tmp, ThreadPoolExecutor(4) as pool:
            tmp = Path(tmp)
            try:
                copy_records(self.net / "datadirs", "node0", tmp / "node0")
            except (OSError, ValueError, subprocess.SubprocessError):
                self.error("no state records of node0", height)
                return {}

            def compare(slot):
                other = tmp / slot
                try:
                    copy_records(self.net / "datadirs", slot, other)
                    return compare_records(self.net / "build/harness/dash-conformance", tmp / "node0", other, height)
                except (OSError, ValueError, subprocess.SubprocessError) as exc:
                    return {"incomplete": str(exc)}
                finally:
                    other.unlink(missing_ok=True)

            others = [slot for slot in slots if slot != "node0"]
            results = dict(zip(others, pool.map(compare, others)))
        for slot, found in results.items():
            if "mismatch" in found:
                self.metric_page("digest-mismatch", found["mismatch"]["height"], slot)
        if any("incomplete" in found for found in results.values()):
            self.error("state records not compared to the end", height)
        return results

    def write(self, start, end, work, compare=False):
        self.headroom()
        self.report_count += 1
        directory = self.root / f"period-{self.report_count}"
        directory.mkdir(mode=0o700)
        judged = {}
        heights = None
        with tempfile.TemporaryDirectory(dir=directory) as tmp:
            path = Path(tmp) / "period.jsonl"
            try:
                heights = self.log.snapshot(self.net / "observations/obs.jsonl", path)
                if end >= self.config["days"] * 24 * HOUR and not self.log.saw_run:
                    self.error("Run observation missing at deadline", None)
                if heights:
                    gate = "stage-a" if self.config["run_kind"] == "soak" else "rehearsal"
                    command = [self.net / "build/harness/mixnet-judge", path, "--plan", self.root / "plan.json",
                               "--gate", gate]
                    result = subprocess.run(command, text=True, capture_output=True)
                    judged = json.loads(result.stdout)
                    if result.returncode not in (0, 1, 2) or not isinstance(judged, dict):
                        raise ValueError("invalid judge result")
                    for row in judged["report"]["criteria"]:
                        if row["verdict"]["status"] == "fail":
                            self.page("judge-fail-" + row["criterion"], heights[1], row.get("slot"))
                    for page in (judged["metrics"] or {}).get("pages", []):
                        self.metric_page(page["kind"], page["height"], page["detail"])
                    if judged["metrics_error"]:
                        self.error("judge metrics error", heights[1], period=True)
            except (OSError, ValueError, KeyError, TypeError, subprocess.SubprocessError):
                self.error("period observation or judge error", self.log.height, period=True)
        states = self.compare_states() if compare else None
        actions, skipped = work.get("chaos", []), work.get("chaos_skipped", [])
        lags = work.get("relay_lags", [])
        tallies = work.get("tallies", {})
        delta = {key: value - self.tallies.get(key, 0) for key, value in tallies.items()}
        def stamp(seconds):
            return datetime.fromtimestamp(self.wall_start + seconds, timezone.utc).isoformat()
        lines = [f"# Soak period {self.report_count}", "", f"{stamp(start)} to {stamp(end)}",
                 f"Run kind: {self.config['run_kind']}",
                 f"Height range: {heights[0]}..{heights[1]}" if heights else "Height range: no completed interval",
                 "", "## Judge verdicts and devnet metrics", "", "```json",
                 json.dumps(judged, indent=2) if judged else "null", "```", "", workload.ASSET, "",
                 *(["## State records against node0's", "", json.dumps(states, sort_keys=True), ""] if compare else []),
                 "## Chaos", "", f"Completed ({len(actions) - self.action_count}):",
                 json.dumps(actions[self.action_count:]), "Skipped (load and page skips do not count):",
                 json.dumps(skipped[self.skip_count:]), "Rolling status: " +
                 work.get("NotRun", {}).get("rolling", "no skip recorded"), "",
                 "## Workload tallies", "", json.dumps(delta, sort_keys=True), "",
                 f"Blocks some slot had only after {workload.LAG_LIMIT} s: {len(lags) - self.lag_count}",
                 json.dumps(lags[self.lag_count:]), "", "## Harness errors", "",
                 f"Period: {len(self.period_errors)}. Run total: {len(self.errors)}.",
                 *self.period_errors, "", "## Binary SHA-256", "", json.dumps(self.hashes(), sort_keys=True), ""]
        tmp = directory / "report.tmp"
        tmp.write_text("\n".join(lines))
        tmp.replace(directory / "report.md")
        self.action_count, self.skip_count, self.lag_count = len(actions), len(skipped), len(lags)
        self.tallies = tallies.copy()
        self.period_errors.clear()


def up_command(root, config):
    blocks = math.ceil(config["days"] * 24 * HOUR / workload.SPACING)
    return [HERE / "up.sh", "--run-dir", root / "devnet", "--subnet", config["subnet"],
            "--dashd", config["dashd"], *(["--rdashd", config["rdashd"]] if config["rdashd"] else []),
            *(["--digest-dashd", config["digest_dashd"]] if config.get("digest_dashd") else []),
            "--plan", root / "plan.json", "--harness-tree", TREE, "--workload", "--soak",
            "--minimum-difficulty-blocks", str(workload.SUPERBLOCK + blocks + workload.MARGIN),
            "--", sys.executable, "-I", "-B", __file__, "_drive", str(config["days"] * 24)]


def service(root, stop):
    require_headroom()
    config = read(root / "soak.json")
    duration, period = config["days"] * 24 * HOUR, config["report_hours"] * HOUR
    reports = Reports(root, config)
    started = time.monotonic()
    previous = 0
    due = min(period, duration)
    try:
        child = subprocess.Popen(up_command(root, config), env={**os.environ, "O12B_KEEP_FAILED": "1"})
    except OSError:
        reports.error("could not start up.sh", None)
        reports.write(0, time.monotonic() - started, {})
        return 1
    def terminate():
        stop.wait(max(0, duration - (time.monotonic() - started)))
        stop.set()
        if child.poll() is None:
            child.terminate()

    guard = threading.Thread(target=terminate)
    guard.start()
    try:
        while True:
            elapsed = time.monotonic() - started
            work = reports.inspect(stopping=stop.is_set())
            code = child.poll()
            if code is not None or stop.is_set() or elapsed >= duration:
                if code and not stop.is_set() and not reports.errors:
                    reports.error(f"up.sh exited {code}", reports.log.height)
                break
            if elapsed >= due:
                reports.write(previous, elapsed, work)
                previous = elapsed
                due = min(due + period, duration)
            stop.wait(min(1, max(0, due - (time.monotonic() - started))))
    finally:
        stop.set()
        guard.join()
        code = child.wait()
    if code == STILL_RUNNING:
        reports.error("the failed run's containers could not all be stopped", reports.log.height)
    elif code not in (0, 143, -signal.SIGTERM) and not reports.errors:
        reports.error(f"up.sh exited {code}", reports.log.height)
    reports.write(previous, min(duration, time.monotonic() - started), reports.inspect(stopping=True),
                  compare=bool(config.get("digest_dashd")) and code != STILL_RUNNING)
    data = reports.net / "datadirs"
    if code in (0, 143) and not reports.page_count and not config.get("digest_dashd") and data.exists():
        shutil.rmtree(data)
    return int(bool(reports.errors or reports.page_count))


def main(argv):
    if argv[:1] == ["_drive"]:
        subprocess.run([HERE / "bootstrap.py", "--defer-judge"], check=True)
        subprocess.run([sys.executable, "-I", "-B", HERE / "workload.py", "--hours", argv[1],
                        "--seed", "1"], check=True)
        while True:
            signal.pause()
    if argv[:1] == ["_service"]:
        os.umask(0o077)
        stop = threading.Event()
        for sig in (signal.SIGTERM, signal.SIGINT):
            signal.signal(sig, lambda *_: stop.set())
        return service(Path(argv[1]), stop)
    launch(arguments(argv))
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main(sys.argv[1:]))
    except (OSError, ValueError, KeyError, subprocess.SubprocessError) as exc:
        sys.exit(gen.refusal(exc))
