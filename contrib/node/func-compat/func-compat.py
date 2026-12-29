#!/usr/bin/env python3
"""Dash Core's functional tests against rdashd, per pinned release (O11; A1 §4.8).

The pin is v24.0 only (DEC-82, DEC-359): rdashd has no v23.1 profile. The frozen local
branch node/func-compat-v23.1 is not a pin and is never run.

Each pin has a local Core branch (`node/func-compat-<pin>`, never pushed) carrying the
func-compat patch set: per-node-index binary selection (`RDASHD_NODES` / `--rust-nodes`,
test_framework/rust_nodes.py), the passlist `test/functional/rust_passlist.txt` and the
expected failures `test/functional/rust_expected_failures.txt`.

  func-compat.py build --pin v24.0 [--wallet]         # export the tree, write config.ini
  func-compat.py run --pin v24.0 --phase M2 [-j 4]    # test_runner.py; writes the matrix
  func-compat.py ratchet --matrix <matrix.json>       # refuse a regression (exit 1)
  func-compat.py ratchet --matrix <m> --update        # grow the passlist in --core's worktree
  func-compat.py ratchet --matrix <m> --rerun <r1> --rerun <r2> --rerun <r3>
                                                      # clear a passlisted test's failure in <m> that
                                                      # three later runs of the same binaries passed
  func-compat.py patch --pin v24.0 [--check]          # write the branch's patch set to core-tests.patch,
                                                      # for functional.yml, which has only Core's tag;
                                                      # --check: exit 1 if it is out of date
  func-compat.py adaptations --pin v24.0              # fail if rdashd now takes an adapted option/RPC
  func-compat.py netns --pin v24.0                    # the bind and discover tests that need routable
                                                      # addresses, in a network namespace that has
                                                      # them (P8 S5); every node on rdashd
  func-compat.py mixed-a --pin v24.0 [--update]      # mixed mode A over every DTF test (O12a):
                                                      # diff against mixed-a.json (exit 1), or rewrite it;
                                                      # --observer: add an rdashd observer; mixed-a-obs.json
  func-compat.py g2 --pin v24.0 [--mn K] [--update]   # G2 (CH5): the LLMQ tests with masternode K
                                                      # on rdashd, all else dashd; diff against
                                                      # g2-llmq.json (exit 1), or rewrite it;
                                                      # --probe-drop OPT: a probe past a refusal;
                                                      # --probe-skip RPC: past an unserved read;
                                                      # one run at a time (the g2 port lock; exit
                                                      # 75 after --lock-wait)
  func-compat.py mixed-b --pin v24.0 --preset modebN|altN [--caps C] [--update]
                                                      # mode B (O12b): N masternodes, all
                                                      # on rdashd or every other one; diff against mixed-b.json
                                                      # (exit 1; 3 for criteria fail/incomplete only);
                                                      # default caps mn,qdata,sig,lock,gbt,dkg;
                                                      # none is a rehearsal
  func-compat.py mixed-b --pin v24.0 --preset P --c4  # C4's DKG cases only (DEC-2296): needs the
                                                      # dkg cap and a rust and a dashd masternode
                                                      # (alt5); mixed-b-c4-result.json; never
                                                      # compared, no --update
  func-compat.py stage-a --result R... --write W      # mode B's aggregate criteria.json, Stage-A line
                     [--c4-result R...]              # C4 from `mixed-b --c4` runs of the same rdashd
  func-compat.py selftest                             # the ratchet and parsers on fixed inputs

The tree is `git archive` of the branch's test/, share/rpcauth/, contrib/linearize/
(feature_loadblock's), src/rpc/client.cpp (rpc_help's) and src/test/data/asmap.raw
(feature_asmap's) under --work, with a config.ini whose BUILDDIR holds links to the pin's
release dashd and dash-cli (from contrib/setup-dashd.py's cache): those build the chain
cache and run every node the mask leaves to Core. Nothing in --core is written except by
`ratchet --update`.

Matrix statuses: pass, fail, expected-fail (listed in rust_expected_failures.txt), skip.
The ratchet (`judge`) refuses:
- a passlisted test that did not pass (a regression);
- an expected failure that passed (move it with --update: the list only shrinks);
- a test of the run's phases that failed and has no expected-failures entry (a skip is the
  test's own verdict on the host, as with dashd, and is refused only on the passlist);
- an expected-failures entry whose owner is not a BACKLOG row or a PLAN task;
- a test on both lists, or a listed test the pin does not have;
- a test the branch's history ever passlisted that the passlist no longer has;
- a passlisted test that passed without starting rdashd: the patched framework appends a test's
  runner name to $RDASHD_STARTS at every rdashd start, so an empty or narrow mask, or a test's
  own binary=, cannot pass the ratchet on dashd alone (BL-356).
`ratchet --update` writes only when the sole refusals are expected failures that passed, for a
run with the phase's own mask at the branch's tip, into a clean worktree with the branch checked
out; otherwise it is a refusal too.
"""

import argparse
import contextlib
import fcntl
import fnmatch
import functools
import hashlib
import io
import json
import os
import random
import re
import shlex
import shutil
import signal
import socket
import subprocess
import sys
import tarfile
import tempfile
import threading
import time
import tomllib
from collections import Counter
from dataclasses import dataclass
from pathlib import Path

HERE = Path(__file__).resolve().parent
RDC = HERE.parents[2]
PASSLIST = "test/functional/rust_passlist.txt"
XFAIL = "test/functional/rust_expected_failures.txt"
STATUSES = ("pass", "fail", "expected-fail", "skip")


@dataclass(frozen=True)
class Pin:
    branch: str
    tag: str  # the release tag the branch starts from
    release: str  # contrib/setup-dashd.py's DASHVERSION


PINS = {
    "v24.0": Pin("node/func-compat-v24.0-v2407", "v24.0.7", "24.0.7"),
}

# What `build` exports, recorded in the tree's stamp: a tree exported with other paths is
# exported again. A list, as the stamp's JSON gives it back.
EXPORT_PATHS = ["test", "share/rpcauth", "contrib/linearize", "src/rpc/client.cpp",
                "src/test/data/asmap.raw"]


def load_phases(path=HERE / "phases.toml"):
    with open(path, "rb") as f:
        return tomllib.load(f)  # dicts keep the file's order: the phase order


def phases_upto(phases, upto):
    """Every phase up to and including `upto`, in order."""
    names = list(phases)
    if upto not in names:
        raise SystemExit(f"unknown phase {upto}; phases: {', '.join(names)}")
    return [phases[name] for name in names[: names.index(upto) + 1]]


def phase_patterns(phases, upto):
    """The test patterns of every phase up to and including `upto`."""
    return [p for phase in phases_upto(phases, upto) for p in phase["tests"]]


def phase_blocked(phases, upto):
    """The blocked tests of every phase up to and including `upto`: {stem: what it waits for}."""
    return {t: why for phase in phases_upto(phases, upto)
            for t, why in phase.get("blocked", {}).items()}


def phase_tests(phases, upto, scripts):
    """The scripts (runner names) of every phase up to and including `upto`, but the blocked."""
    patterns = phase_patterns(phases, upto)
    held = phase_blocked(phases, upto)
    return [s for s in scripts
            if stem(s) not in held and any(fnmatch.fnmatchcase(stem(s), p) for p in patterns)]


def unmatched(phases, upto, scripts):
    """The phase patterns no script of the pin matches (a renamed or removed test)."""
    stems = {stem(s) for s in scripts}
    return [p for p in phase_patterns(phases, upto) if not fnmatch.filter(stems, p)]


def selection(names):
    """`names` without those test_runner.py already runs by prefix: it runs every script that
    starts with a name given (`feature_llmq_signing.py` also runs `... --spork21`)."""
    return [n for n in names if not any(o != n and n.startswith(o) for o in names)]


def stem(script):
    """`rpc_bind.py --ipv4` -> `rpc_bind`."""
    return script.split()[0].removesuffix(".py")


# ---- the Core lists -------------------------------------------------------------------------

def parse_passlist(text):
    """One runner name per line; `#` starts a comment."""
    out = []
    for line in text.splitlines():
        line = line.split("#", 1)[0].strip()
        if line:
            out.append(" ".join(line.split()))
    return out


def parse_xfail(text):
    """`<runner name> | <reason> | <owner>` per line -> {name: (reason, owner)}."""
    out = {}
    for n, line in enumerate(text.splitlines(), 1):
        if not line.strip() or line.lstrip().startswith("#"):
            continue
        parts = [p.strip() for p in line.split("|")]
        if len(parts) != 3 or not all(parts):
            raise ValueError(f"expected failures line {n}: want 'test | reason | owner': {line!r}")
        name = " ".join(parts[0].split())
        if name in out:
            raise ValueError(f"expected failures line {n}: {name} is listed twice")
        out[name] = (parts[1], parts[2])
    return out


def known_owners(program):
    """The BACKLOG row IDs and PLAN task IDs: the first column of their tables, not the headers,
    and only IDs with a digit (a task, not a family prefix or a key/value table's key)."""
    ids = set()
    for doc in ("BACKLOG.md", "PLAN.md"):
        lines = (Path(program) / doc).read_text(encoding="utf8").splitlines()
        for line, after in zip(lines, lines[1:] + [""]):
            m = re.match(r"\|\s*\**([A-Za-z][A-Za-z0-9-]*)\**\s*\|", line)
            if m and re.search(r"\d", m.group(1)) and not re.match(r"\|\s*:?-{3,}", after):
                ids.add(m.group(1))
    return ids


def owner_ids(owner):
    """The IDs an owner field names: comma- or space-separated."""
    return owner.replace(",", " ").split()


# ---- results ---------------------------------------------------------------------------------

RESULT = re.compile(r"^(?P<name>\S+\.py(?: [^|]*?)?)\s*\|\s*\S+\s+(?P<status>Passed|Failed|Skipped)\s*\|")


def parse_runner_output(text):
    """test_runner.py's summary table (ANSI off) -> {runner name: Passed|Failed|Skipped}."""
    out = {}
    for line in text.splitlines():
        m = RESULT.match(line.strip())
        if m:
            name = " ".join(m.group("name").split())
            if out.setdefault(name, m.group("status")) != m.group("status"):
                raise ValueError(f"{name} ran twice with different results")
    return out


def expand_selected(selected, results):
    """`selected` with each name the runner reported no result for replaced by the variants it
    reported for that script (`p2p_ibd_stalling.py` -> `p2p_ibd_stalling.py --v1transport`, ...).
    A name with neither stays, so it is still missing."""
    expanded = []
    for name in selected:
        variants = [] if name in results else [r for r in results if r.split(" ", 1)[0] == name]
        expanded.extend(variants or [name])
    return list(dict.fromkeys(expanded))


def classify(results, xfail):
    status = {}
    for name, result in results.items():
        if result == "Passed":
            status[name] = "pass"
        elif result == "Skipped":
            status[name] = "skip"
        else:
            status[name] = "expected-fail" if name in xfail else "fail"
    return status


def judge(matrix, passlist, xfail, scripts, owners, ever_passlisted=()):
    """The ratchet: a list of refusals (empty = accepted)."""
    errors = []
    status, targets = matrix["status"], set(matrix["targets"])
    for name in sorted(set(ever_passlisted) - set(passlist)):
        errors.append(f"{name}: REGRESSION, removed from the passlist")
    for name in sorted(set(passlist) & set(xfail)):
        errors.append(f"{name}: on both the passlist and the expected failures")
    for name in sorted((set(passlist) | set(xfail)) - set(scripts)):
        errors.append(f"{name}: listed, but the pin has no such test")
    for name, (_, owner) in sorted(xfail.items()):
        ids = owner_ids(owner)
        if not ids or any(i not in owners for i in ids):
            errors.append(f"{name}: owner {owner!r} names no BACKLOG row or PLAN task")
    starts = matrix.get("rdashd_starts", {})
    for name in passlist:
        if name not in status:
            if matrix["complete"]:
                errors.append(f"{name}: REGRESSION, passlisted but not run")
        elif status[name] != "pass":
            errors.append(f"{name}: REGRESSION, passlisted but {status[name]}")
        elif not starts.get(name):
            errors.append(f"{name}: passlisted, but passed without starting rdashd")
    for name, st in sorted(status.items()):
        if name in xfail and st == "pass" and starts.get(name):
            errors.append(f"{name}: {UNEXPECTED_PASS}")
        elif name in targets and name not in passlist and name not in xfail and st == "fail":
            errors.append(f"{name}: failed with no expected-failures entry")
    return errors


UNEXPECTED_PASS = "expected to fail but passed; move it to the passlist (--update)"


def update(passlist, xfail, matrix):
    """The lists after a run: every passing target and expected failure that started rdashd joins
    the passlist."""
    starts = matrix.get("rdashd_starts", {})
    passed = [n for n, st in matrix["status"].items()
              if st == "pass" and starts.get(n) and n not in passlist
              and (n in matrix["targets"] or n in xfail)]
    return passlist + sorted(passed), {n: v for n, v in xfail.items() if n not in passed}


def header(path):
    """The comment lines a list file starts with, which a rewrite keeps."""
    text = path.read_text(encoding="utf8") if path.exists() else ""
    lines = text.splitlines(keepends=True)
    return "".join(lines[: next((i for i, l in enumerate(lines) if not l.startswith("#")), len(lines))])


def render_passlist(names):
    return "".join(f"{n}\n" for n in names)


def render_xfail(xfail):
    return "".join(f"{n} | {reason} | {owner}\n" for n, (reason, owner) in xfail.items())


def render_matrix(matrix):
    status = matrix["status"]
    counts = {s: sum(1 for v in status.values() if v == s) for s in STATUSES}
    lines = [
        f"# func-compat matrix: {matrix['pin']}, phase {matrix['phase']}",
        "",
        f"Core `{matrix['branch']}` at `{matrix['core_commit']}`; rdashd `{matrix['rdashd']}`;"
        f" rust nodes `{matrix['rust_nodes']}`; {'complete' if matrix['complete'] else 'partial'} run.",
        "",
        "| " + " | ".join(STATUSES) + " |",
        "|" + "---|" * len(STATUSES),
        "| " + " | ".join(str(counts[s]) for s in STATUSES) + " |",
        "",
        "| test | status | rdashd starts | owner |",
        "|---|---|---|---|",
    ]
    for name in sorted(status):
        owner = matrix["owners"].get(name, "")
        lines.append(f"| `{name}` | {status[name]} | {matrix['rdashd_starts'].get(name, 0)} | {owner} |")
    return "\n".join(lines) + "\n"


# ---- the tree --------------------------------------------------------------------------------

def git(core, *args):
    return subprocess.run(["git", "-C", str(core), *args], check=True, capture_output=True,
                          text=True).stdout


def release_bin(release):
    cache = Path(os.environ.get("RUST_DASHCORE_TEST_CACHE", Path.home() / ".rust-dashcore-test"))
    bindir = cache / f"dashcore-{release}" / "bin"
    if not (bindir / "dashd").exists():
        subprocess.run([sys.executable, str(RDC / "contrib/setup-dashd.py")], check=True,
                       env={**os.environ, "DASHVERSION": release}, stdout=subprocess.DEVNULL)
    return bindir


def tag_of(core, branch):
    """The release tag `branch` starts from (its nearest tag)."""
    return git(core, "describe", "--tags", "--abbrev=0", f"{branch}^{{commit}}").strip()


def tree_dir(work, pin_name, wallet, branch=None):
    """The export of the pin's branch, or of another `branch` (mixed-a's) beside it, so that runs
    of the two never replace each other's tree."""
    name = f"{pin_name}-{'wallet' if wallet else 'nowallet'}"
    if branch and branch != PINS[pin_name].branch:
        name += "-" + branch.replace("/", "_")
    return Path(work) / name


def core_patch(core, pin, branch=None):
    """The func-compat patch set: everything `branch` (the pin's by default) changes on the pin's tag."""
    # Every option that a user's configuration could change, so that `git apply` always takes the result.
    return git(core, "diff", "--no-color", "--no-ext-diff", "--no-textconv", "--no-renames", "--full-index", "--binary",
               "--src-prefix=a/", "--dst-prefix=b/", pin.tag, branch or pin.branch)


def patch(args, path=HERE / "core-tests.patch"):
    text = core_patch(args.core, PINS[args.pin], args.branch)
    if args.check:
        if path.exists() and path.read_text(encoding="utf8") == text:
            return 0
        print(f"{path.name} is not {args.branch or PINS[args.pin].branch}'s patch set; run `func-compat.py patch`",
              file=sys.stderr)
        return 1
    path.write_text(text, encoding="utf8")
    return 0


def build(core, work, pin_name, wallet, branch=None, release=None):
    """Export the pin's test tree (or `branch`'s) under --work and write its config.ini, with the
    pin's release binaries (or `release`'s); returns the tree."""
    pin = PINS[pin_name]
    branch = branch or pin.branch
    release = release or pin.release
    commit = git(core, "rev-parse", f"{branch}^{{commit}}").strip()
    tree = tree_dir(work, pin_name, wallet, branch)
    stamp = tree / "tree.json"
    old = json.loads(stamp.read_text()) if stamp.exists() else {}
    if not (old.get("commit") == commit and old.get("paths") == EXPORT_PATHS):
        shutil.rmtree(tree, ignore_errors=True)
        (tree / "src").mkdir(parents=True)
        archive = subprocess.run(["git", "-C", str(core), "archive", commit, *EXPORT_PATHS],
                                 check=True, capture_output=True).stdout
        with tarfile.open(fileobj=io.BytesIO(archive)) as tar:
            tar.extractall(tree / "src", filter="data")
    bindir = release_bin(release)
    builddir = tree / "build"
    (builddir / "src").mkdir(parents=True, exist_ok=True)
    for name in ("dashd", "dash-cli", "dash-util", "dash-wallet"):
        link = builddir / "src" / name
        link.unlink(missing_ok=True)
        link.symlink_to(bindir / name)
    src = tree / "src"
    config = (src / "test/config.ini.in").read_text(encoding="utf8")
    subst = {
        "@PACKAGE_NAME@": "Dash Core", "@PACKAGE_BUGREPORT@": "https://github.com/dashpay/dash/issues",
        "@abs_top_srcdir@": str(src), "@abs_top_builddir@": str(builddir), "@EXEEXT@": "",
        "@ENABLE_WALLET_TRUE@": "" if wallet else "#", "@USE_SQLITE_TRUE@": "" if wallet else "#",
        "@USE_BDB_TRUE@": "" if wallet else "#",
        "@BUILD_BITCOIN_CLI_TRUE@": "", "@BUILD_BITCOIN_UTIL_TRUE@": "",
        "@BUILD_BITCOIN_WALLET_TRUE@": "", "@BUILD_BITCOIND_TRUE@": "", "@ENABLE_ZMQ_TRUE@": "",
        "@ENABLE_EXTERNAL_SIGNER_TRUE@": "",
    }
    for key, value in subst.items():
        config = config.replace(key, value)
    config = re.sub(r"^@[A-Z_]+_TRUE@", "#", config, flags=re.M)  # fuzz, USDT
    (src / "test/config.ini").write_text(config, encoding="utf8")
    stamp.write_text(json.dumps({"pin": pin_name, "branch": branch, "commit": commit,
                                 "release": release, "wallet": wallet, "paths": EXPORT_PATHS}))
    return tree


def scripts_of(tree, listed="ALL_SCRIPTS"):
    """test_runner.py's list `listed` (ALL_SCRIPTS by default) for the tree."""
    code = ("import sys, json; sys.path.insert(0, sys.argv[1]); import test_runner;"
            " print(json.dumps(getattr(test_runner, sys.argv[2])))")
    out = subprocess.run([sys.executable, "-c", code, str(tree / "src/test/functional"), listed],
                         check=True, capture_output=True, text=True).stdout
    return [" ".join(s.split()) for s in json.loads(out)]


def pylib(work):
    """A directory with the framework's one third-party module (dash_hash, X11)."""
    lib = Path(work) / "pylib"
    probe = [sys.executable, "-c", "import dash_hash"]
    if subprocess.run(probe, env={**os.environ, "PYTHONPATH": str(lib)}, capture_output=True).returncode:
        subprocess.run([sys.executable, "-m", "pip", "install", "--quiet", "--target", str(lib),
                        "dash_hash==1.5.1"], check=True)
    return lib


def binary_hashes(rdashd, rdash_cli):
    """The sha256 of the two binaries' contents, as a matrix records them."""
    return {f"{key}_sha256": hashlib.sha256(Path(exe).read_bytes()).hexdigest()
            for key, exe in (("rdashd", rdashd), ("rdash_cli", rdash_cli))}


def run(args):
    phases = load_phases()
    phase = phases.get(args.phase) or sys.exit(f"unknown phase {args.phase}")
    mask = args.rust_nodes if args.rust_nodes is not None else phase.get("rust_nodes")
    if mask is None:
        sys.exit(f"phase {args.phase} has no rust_nodes mask (mode A: `mixed-a`; mode B: M7)")
    tree = build(args.core, args.work, args.pin, phase["wallet"])
    meta = json.loads((tree / "tree.json").read_text())
    scripts = scripts_of(tree)
    targets = phase_tests(phases, args.phase, scripts)
    for pattern in unmatched(phases, args.phase, scripts):
        print(f"phases: {pattern} matches no test at {args.pin}", file=sys.stderr)
    passlist, xfail = read_lists(args.core, PINS[args.pin].branch)
    selected = args.tests or sorted(set(targets) | set(passlist) | set(xfail))
    rdashd, rdash_cli, stale = check_adaptations(tree, args.rdashd, args.rdash_cli, args.tmpdirprefix)
    out = Path(args.out)
    out.mkdir(parents=True, exist_ok=True)
    # Unique to this run: a concurrent run with the same --out cannot lend it its starts.
    fd, starts_log = tempfile.mkstemp(prefix=f"rdashd-starts-{args.pin}-{args.phase}-", suffix=".log", dir=out)
    os.close(fd)
    starts_log = Path(starts_log)
    env = {**os.environ, "RDASHD": str(without_mnxcheck(rdashd, out)), "RDASH_CLI": str(rdash_cli), "RDASHD_NODES": mask,
           "RDASHD_STARTS": str(starts_log), "PYTHONPATH": str(pylib(args.work)), "RDASHD_OBSERVER": "0"}
    log = out / f"runner-{args.pin}-{args.phase}.log"
    cmd = [sys.executable, str(tree / "src/test/functional/test_runner.py"), f"--jobs={args.jobs}",
           f"--tmpdirprefix={args.tmpdirprefix}", "--combinedlogslen=200", *selection(selected)]
    started = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
    hashes = binary_hashes(rdashd, rdash_cli)
    with open(log, "w") as f:
        subprocess.run(cmd, env=env, stdout=f, stderr=subprocess.STDOUT)
    if binary_hashes(rdashd, rdash_cli) != hashes:
        sys.exit(f"{rdashd} or {rdash_cli} was replaced during the run; run again")
    starts = starts_log.read_text(encoding="utf8").splitlines()
    starts_log.unlink()
    results = parse_runner_output(log.read_text(encoding="utf8", errors="replace"))
    selected = expand_selected(selected, results)
    missing = [s for s in selected if s not in results]
    if missing:
        sys.exit(f"test_runner.py reported no result for {missing}; see {log}")
    status = classify(results, xfail)
    matrix = {
        "pin": args.pin, "phase": args.phase, "branch": meta["branch"], "core_commit": meta["commit"],
        "rdashd": str(rdashd), "rust_nodes": mask, "complete": not args.tests, "started": started, **hashes,
        "targets": [t for t in targets if t in status], "status": status,
        "owners": {n: xfail[n][1] for n in status if n in xfail},
        "rdashd_starts": count_starts(starts, status),
    }
    path = out / f"matrix-{args.pin}.json"
    path.write_text(json.dumps(matrix, indent=1, sort_keys=True) + "\n")
    (out / f"matrix-{args.pin}.md").write_text(render_matrix(matrix))
    print(render_matrix(matrix))
    print(f"matrix: {path}")
    return ratchet_matrix(args, matrix, scripts, passlist, xfail) or (1 if stale else 0)


# The tests test_runner.py skips or runs without a routable address, with the option that says the
# host has 1.1.1.1 and 2.2.2.2, which `netns` puts on two interfaces of a fresh namespace; and the
# test of the RPC port on ::1, which the framework skips on every host.
NETNS_TESTS = {
    "feature_bind_port_discover": ["--ihave1111and2222"],
    "feature_bind_port_externalip": ["--ihave1111"],
    "feature_discover": [],
    "rpc_bind": ["--ipv6"],
}
# A dummy interface, not an alias on lo: Discover() leaves out loopback interfaces.
NETNS_SETUP = ("set -e; ip link set lo up; for n in 1 2; do ip link add d$n type dummy;"
               " ip addr add $n.$n.$n.$n/32 dev d$n; ip link set d$n up; done; exec \"$@\"")
# As shipped, dashd v24.0.7 itself fails the two bind_port tests: the framework gives a node without
# a -bind one on 0.0.0.0, where the tests need none, and connects the nodes over 127.0.0.1, where
# those bound to 1.1.1.1 don't listen. This runs a test without either. test_ipv6_local() is False on
# every host in v24.0.7 (netutil.py); the namespace's loopback has ::1, so here it is True.
NETNS_RUN = """
import runpy, sys
sys.argv = sys.argv[1:]
sys.path.insert(0, sys.argv[0].rpartition("/")[0])
from test_framework import netutil
from test_framework.test_framework import BitcoinTestFramework
netutil.test_ipv6_local = lambda: True
add_nodes = BitcoinTestFramework.add_nodes
def without_binds(self, *args, **kwargs):
    add_nodes(self, *args, **kwargs)
    for node in self.nodes:
        node.has_explicit_bind = True
BitcoinTestFramework.add_nodes = without_binds
BitcoinTestFramework.setup_network = BitcoinTestFramework.setup_nodes
runpy.run_path(sys.argv[0], run_name="__main__")
"""


def netns_command(tree, name, tmpdir):
    """The command that runs `name` in a user and network namespace of its own; no root needed."""
    functional = tree / "src/test/functional"
    return ["unshare", "--user", "--map-root-user", "--net", "sh", "-c", NETNS_SETUP, "sh",
            sys.executable, "-c", NETNS_RUN, str(functional / f"{name}.py"), f"--tmpdir={tmpdir}",
            f"--configfile={tree / 'src/test/config.ini'}", *NETNS_TESTS[name]]


def netns_failure(name, status, starts):
    """Why `name` did not prove rdashd, or None: a skip (77) and a run without rdashd are refused."""
    if status:
        return f"{name}: " + ("skipped" if status == 77 else f"failed (exit {status})")
    return None if starts else f"{name}: passed without starting rdashd"


def netns(args):
    tree = build(args.core, args.work, args.pin, False)
    rdashd, rdash_cli, stale = check_adaptations(tree, args.rdashd, args.rdash_cli, args.tmpdirprefix)
    Path(args.tmpdirprefix).mkdir(mode=0o700, parents=True, exist_ok=True)
    out = Path(tempfile.mkdtemp(prefix="netns-", dir=args.tmpdirprefix))
    failures = []
    for name in NETNS_TESTS:
        starts, log = out / f"{name}.starts", out / f"{name}.log"
        env = {**os.environ, "RDASHD": str(rdashd), "RDASH_CLI": str(rdash_cli), "RDASHD_NODES": "all",
               "RDASHD_STARTS": str(starts), "PYTHONPATH": str(pylib(args.work)), "RDASHD_OBSERVER": "0"}
        with open(log, "w") as f:
            status = subprocess.run(netns_command(tree, name, out / name), env=env, stdout=f,
                                    stderr=subprocess.STDOUT).returncode
        failure = netns_failure(name, status, starts.exists() and starts.read_text().split())
        print(failure or f"{name}: pass")
        if failure:
            failures.append(failure)
    if failures:
        print(f"netns: logs and datadirs in {out}", file=sys.stderr)
        return 1
    shutil.rmtree(out)
    return 1 if stale else 0


def count_starts(lines, names):
    """{runner name: rdashd starts} from the $RDASHD_STARTS file's lines, for each of `names`."""
    counts = Counter(lines)
    return {n: counts[n] for n in names}


def read_lists(core, branch):
    """The branch's passlist and expected failures; a missing file is an error, not an empty list."""
    return parse_passlist(git(core, "show", f"{branch}:{PASSLIST}")), parse_xfail(git(core, "show", f"{branch}:{XFAIL}"))


def ever_passlisted(core, pin):
    """Every test a commit of the pin's branch added to the passlist."""
    log = git(core, "log", "-p", "--cc", "--no-color", "--no-ext-diff", "--format=",
              f"{pin.tag}..{pin.branch}", "--", PASSLIST)
    return {n for line in log.splitlines() if line.startswith("+") and not line.startswith("+++")
            for n in parse_passlist(line[1:])}


def check_update(worktree, pin, matrix, errors):
    """Why `--update` may not write into `worktree` (None: it may)."""
    if matrix["rust_nodes"] != load_phases()[matrix["phase"]].get("rust_nodes"):
        return f"the run's mask {matrix['rust_nodes']!r} is not the phase's"
    if any(not e.endswith(UNEXPECTED_PASS) for e in errors):
        return "the run has refusals besides expected failures that passed"
    if git(worktree, "rev-parse", pin.branch).strip() != matrix["core_commit"]:
        return f"{pin.branch} moved since the run (matrix at {matrix['core_commit'][:12]}); run again"
    head = subprocess.run(["git", "-C", str(worktree), "symbolic-ref", "-q", "HEAD"], capture_output=True, text=True)
    if head.stdout.strip() != f"refs/heads/{pin.branch}":
        return f"{worktree} does not have {pin.branch} checked out"
    if git(worktree, "status", "--porcelain", "--", PASSLIST, XFAIL).strip():
        return f"{worktree} has uncommitted list edits"
    return None


def ratchet_matrix(args, matrix, scripts, passlist, xfail):
    pin = PINS[matrix["pin"]]
    owners, history = known_owners(args.program), ever_passlisted(args.core, pin)
    errors = judge(matrix, passlist, xfail, scripts, owners, history)
    if args.update:
        worktree = Path(args.update)
        refusal = check_update(worktree, pin, matrix, errors)
        if refusal:
            errors.append(f"not updating: {refusal}")
        else:
            passlist, xfail = update(passlist, xfail, matrix)
            for path, body in ((worktree / PASSLIST, render_passlist(passlist)), (worktree / XFAIL, render_xfail(xfail))):
                path.write_text(header(path) + body, encoding="utf8")
            print(f"updated {worktree / PASSLIST} and {worktree / XFAIL}; commit them on {pin.branch},"
                  " then run `func-compat.py patch`")
            errors = judge(matrix, passlist, xfail, scripts, owners, history)
    for e in errors:
        print(f"ratchet: {e}", file=sys.stderr)
    print(f"ratchet: {'REFUSED' if errors else 'ok'} ({len(passlist)} passlisted, {len(xfail)} expected failures)")
    return 1 if errors else 0


# What a rerun must share with the run, and how many must pass to clear a failure.
RERUN_KEYS = ("pin", "branch", "core_commit", "phase", "rust_nodes", "rdashd_sha256", "rdash_cli_sha256")
MIN_RERUNS = 3


def with_reruns(matrix, reruns, passlist):
    """`matrix` with the failures the reruns clear, and a line on each rerun test. Only a passlisted
    test that failed can be cleared, so a rerun never grows the passlist, and only if it passed in
    every rerun that ran it, MIN_RERUNS or more; otherwise the failure stands."""
    if not reruns:
        return matrix, []
    results = {}
    started = [m.get("started") for m in (matrix, *reruns)]
    if None in started:
        raise SystemExit("ratchet: a matrix without a start time is too old for --rerun")
    if len(set(started)) != len(started) or min(started) != started[0]:
        raise SystemExit("ratchet: each rerun must be a run of its own, later than the matrix")
    for rerun in reruns:
        differs = [k for k in RERUN_KEYS if rerun[k] != matrix[k]]
        if differs:
            raise SystemExit(f"ratchet: the rerun is not of the same run: {', '.join(differs)} differ")
        for name, status in rerun["status"].items():
            if name not in passlist or matrix["status"].get(name) != "fail":
                raise SystemExit(f"ratchet: {name} was rerun but is not a passlisted failure of the run")
            results.setdefault(name, []).append((status, rerun["rdashd_starts"].get(name, 0)))
    status, starts, lines = dict(matrix["status"]), dict(matrix["rdashd_starts"]), []
    for name, runs in sorted(results.items()):
        passed = sum(s == "pass" for s, _ in runs)
        lines.append(f"{name}: failed, then passed {passed} of {len(runs)} reruns")
        if passed == len(runs) >= MIN_RERUNS:
            status[name], starts[name] = "pass", min(n for _, n in runs)
    return {**matrix, "status": status, "rdashd_starts": starts, "reruns": lines}, lines


def ratchet(args):
    path = Path(args.matrix)
    matrix = json.loads(path.read_text())
    passlist, xfail = read_lists(args.core, PINS[matrix["pin"]].branch)
    matrix, lines = with_reruns(matrix, [json.loads(Path(p).read_text()) for p in args.rerun], passlist)
    for line in lines:
        print(f"ratchet: {line}")
    if lines:
        path.with_name(f"{path.stem}-reruns.json").write_text(json.dumps(matrix, indent=1, sort_keys=True) + "\n")
    tree = tree_dir(args.work, matrix["pin"], load_phases()[matrix["phase"]]["wallet"])
    return ratchet_matrix(args, matrix, scripts_of(tree), passlist, xfail)


# ---- the adaptation tripwire ------------------------------------------------------------------

REFUSAL = " is not supported by rdashd yet ("
# Seconds the tripwire retries a method's answer that is neither a result nor -32601 (at startup,
# rdash-cli can read the cookie just before rdashd writes it), once a second.
TRIPWIRE_RETRY = 60


def adaptations_of(tree):
    """rust_nodes.py's ADAPTATIONS, RPC_ADAPTATIONS and MESSAGE_ADAPTATIONS in the tree."""
    code = ("import sys, json; sys.path.insert(0, sys.argv[1]); from test_framework import rust_nodes as r; "
            "print(json.dumps([r.ADAPTATIONS, r.RPC_ADAPTATIONS, r.MESSAGE_ADAPTATIONS]))")
    out = subprocess.run([sys.executable, "-c", code, str(tree / "src/test/functional")], check=True,
                         capture_output=True, text=True, env={**os.environ, "PYTHONPATH": ""}).stdout
    return json.loads(out)


def free_port():
    """A free port below the ephemeral range (32768-60999 collides with client sockets)."""
    for _ in range(100):
        port = random.randrange(20000, 32000)
        with socket.socket() as s:
            try:
                s.bind(("127.0.0.1", port))
                return port
            except OSError:
                continue
    raise SystemExit("no free port below 32000")


def lock_error(rdashd, datadir):
    """The init error of a second rdashd on the running node's `datadir` (probe "datadir-lock")."""
    r = subprocess.run([str(rdashd), f"-datadir={datadir}", "-regtest", "-disablewallet", "-noserver", "-listen=0"],
                       capture_output=True, text=True, timeout=60)
    return r.stderr


PROBES = {"datadir-lock": lock_error}


def harness_error(message):
    """Stop with `message` on stderr and exit status 2: a harness error, no result (not 1, "differs")."""
    print(message, file=sys.stderr, flush=True)
    raise SystemExit(2)


def quote(err, width=200):
    """stderr on one line, cut to `width`."""
    return " ".join(err.split())[:width] or "(no stderr)"


def tripwire(rdashd, rdash_cli, options, methods, scratch, messages=None):
    """What rdashd now accepts or serves of the adaptations: each such line means "drop it".

    `options` is {name: (owner, the value the framework sets)}, `methods` {name: owner},
    `messages` {probe: (owner, framework text, rdashd text)}: a message whose probe's error no
    longer contains the rdashd text means "update or drop it". Only an option rdashd took or a
    method it answered is stale. A method's other answers are retried for TRIPWIRE_RETRY seconds;
    those left, and an option's exit without its refusal, stop the tripwire with the stderr."""
    stale = []
    base = Path(tempfile.mkdtemp(prefix="tripwire-", dir=scratch))
    try:
        for n, (option, (owner, value)) in enumerate(sorted(options.items())):
            datadir = base / f"opt{n}"
            datadir.mkdir()
            args = [str(rdashd), f"-datadir={datadir}", "-regtest", "-disablewallet", "-listen=0",
                    f"-rpcport={free_port()}", f"-{option}={value}"]
            proc = subprocess.Popen(args, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE, text=True)
            accepted = False
            try:
                _, err = proc.communicate(timeout=60)
            except subprocess.TimeoutExpired:  # it started: the option was accepted
                proc.kill()
                proc.communicate()
                err, accepted = "", True
            except BaseException:
                proc.kill()
                proc.wait()
                raise
            if accepted or proc.returncode == 0:
                stale.append(f"rdashd accepts -{option}={value} now ({owner}): drop it from ADAPTATIONS")
            elif f"-{option}{REFUSAL}" not in err:
                harness_error(f"tripwire: rdashd -{option}={value} exited {proc.returncode} without its refusal:"
                              f" {quote(err)}")
        datadir = base / "rpc"
        datadir.mkdir()
        port = free_port()
        # -listen=0: no p2p port, which another node on the box may hold (the regtest default).
        node = subprocess.Popen([str(rdashd), f"-datadir={datadir}", "-regtest", "-disablewallet", "-listen=0",
                                 f"-rpcport={port}"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        try:
            cli = [str(rdash_cli), f"-datadir={datadir}", "-regtest", f"-rpcport={port}", "-rpcwait",
                   "-rpcwaittimeout=60"]
            # Wait for the node itself before anything else: the probes start a second rdashd on its
            # datadir, and -rpcwait does not retry a cookie the node has not written yet.
            deadline = time.monotonic() + 60
            while subprocess.run(cli + ["getblockcount"], capture_output=True).returncode != 0:
                if node.poll() is not None:
                    harness_error(f"tripwire: rdashd exited ({node.returncode}) before answering getblockcount")
                if time.monotonic() > deadline:
                    harness_error("tripwire: rdashd did not answer getblockcount by its 60 s deadline")
                time.sleep(0.2)
            for method, owner in sorted(methods.items()):
                deadline = time.monotonic() + TRIPWIRE_RETRY
                while True:
                    r = subprocess.run(cli + [method], capture_output=True, text=True)
                    if node.poll() is not None:
                        harness_error(f"tripwire: rdashd exited ({node.returncode}) before answering {method}")
                    if r.returncode == 0 or "error code: -32601" in r.stderr:
                        break
                    if time.monotonic() >= deadline:
                        harness_error(f"tripwire: rdash-cli {method} answered neither a result nor -32601 in"
                                      f" {TRIPWIRE_RETRY} s: {quote(r.stderr)}")
                    time.sleep(1)
                if r.returncode == 0:
                    stale.append(f"rdashd serves {method} now ({owner}): drop it from RPC_ADAPTATIONS")
            if node.poll() is not None:
                harness_error(f"tripwire: rdashd exited ({node.returncode}) before the probes")
            for probe, (owner, _, text) in sorted((messages or {}).items()):
                if probe not in PROBES:
                    stale.append(f"no probe for MESSAGE_ADAPTATIONS {probe!r} ({owner})")
                elif text not in PROBES[probe](rdashd, datadir):
                    stale.append(f"rdashd's {probe} error no longer contains {text!r} ({owner}): "
                                 "update MESSAGE_ADAPTATIONS")
            subprocess.run(cli + ["stop"], capture_output=True)
            node.wait(timeout=60)
        finally:
            if node.poll() is None:
                node.kill()
                node.wait()
    finally:
        shutil.rmtree(base, ignore_errors=True)
    return stale


def without_mnxcheck(rdashd, out):
    """A script in `out` that runs `rdashd` with -nomnxcheck, for the framework's $RDASHD: Core's
    tests count the messages a node sends, and a dashd asks its peers for no masternode list."""
    # Named after the path, so concurrent runs with the same --out write the same script.
    script = Path(out).resolve() / f"rdashd-{hashlib.sha256(os.fsencode(rdashd)).hexdigest()[:8]}"
    fd, new = tempfile.mkstemp(prefix=script.name, dir=script.parent)
    with os.fdopen(fd, "w") as f:
        f.write(f'#!/bin/sh\nexec {shlex.quote(str(rdashd))} -nomnxcheck "$@"\n')
    os.chmod(new, 0o755)
    os.replace(new, script)
    return script


def check_adaptations(tree, rdashd, rdash_cli, scratch):
    """Run the tripwire; returns the resolved (rdashd, rdash-cli) and the stale lines."""
    rdashd, rdash_cli, scratch = Path(rdashd).resolve(), Path(rdash_cli).resolve(), Path(scratch)
    scratch.mkdir(mode=0o700, parents=True, exist_ok=True)
    options, methods, messages = adaptations_of(tree)
    stale = tripwire(rdashd, rdash_cli, options, methods, scratch, messages)
    for line in stale:
        print(f"adaptations: {line}", file=sys.stderr)
    print(f"adaptations: {'STALE' if stale else 'ok'} ({len(options)} options, {len(methods)} methods,"
          f" {len(messages)} messages)")
    return rdashd, rdash_cli, stale


# ---- mixed mode A (O12a) --------------------------------------------------------------------
#
# Every DashTestFramework test runs with node 0 and the masternodes on dashd and every other node
# on rdashd (A1 §4.8; rust_nodes.py's role mask "non-mn"). Its result is one passlist for the
# whole mode, every test with its status and every failure with its class, committed as
# mixed-a.json. `mixed-a` regenerates it and diffs it against the committed file (exit 1 on any
# difference); `--update` rewrites the file instead.

# The passlist per variant: literal mode A, and the observer variant (DEC-451), the same run plus
# one rdashd node connected to node 0 after DashTestFramework's setup (RDASHD_OBSERVER=1).
MIXED_A, MIXED_A_OBS = "mixed-a", "mixed-a-obs"
MIXED_A_MASK = "non-mn"
# Observer-only in the observer variant (DEC-3033): every test node on dashd, cited by the passlist's head.
MIXED_A_OBSERVER_ONLY = {}
# The Core branch with mode A's hooks (the role mask, the observer, RPC_FAILURE); `mixed-a` and the
# nightly export it unless --branch says otherwise, and refuse a tree without MIXED_A_HOOKS.
MIXED_A_CORE_BRANCH = "node/o12a-mixed-a-v2407"
# The release that branch's tree is from, which mixed-a runs its Core nodes on; kept apart from
# PINS' so the two can move separately.
MIXED_A_RELEASE = "24.0.7"
MIXED_A_HOOKS = {
    "test/functional/test_framework/rust_nodes.py": ("NON_MN", "RDASHD_OBSERVER", "RPC_FAILURE"),
    "test/functional/test_framework/test_framework.py": (
        "rust_nodes.masternodes()", "add_rust_observer", "rejoin_rust_observer", "rpc_failure",
        "not linking the rdashd observer", "the rdashd observer exited with status"),
}
# A node's p2p, rpc and tor ports fall in ranges starting here, +10000 and +20000, each 10000 wide
# (util.py _port), so they stay below 32768; the default 11000 would put its tor ports in the
# ephemeral range.
MIXED_A_PORT_MIN = 2700
FAILURE_CLASSES = ("unimplemented-rpc", "unimplemented-option", "divergence", "harness", "timeout")
# test_runner.py sections: a failed test's datadir, and a node that exited non-zero at stop.
DATADIR = re.compile(r"Not cleaning up dir (.+?)(?: due to perf data)?\s*$", re.M)
STOP_EXIT = re.compile(r"Node returned non-zero exit code \(-?\d+\) when stopping")
DTF = re.compile(r"^class \w+ *\((?:\w+, *)*DashTestFramework\)", re.M)


def missing_hooks(tree, hooks=MIXED_A_HOOKS):
    """`hooks` ({path: tokens}) the exported `tree` lacks, as `file: token`."""
    missing = []
    for path, tokens in hooks.items():
        source = tree / "src" / path
        text = source.read_text(encoding="utf8") if source.exists() else ""
        missing.extend(f"{path}: {token}" for token in tokens if token not in text)
    return missing


def dtf_scripts(tree, scripts):
    """The runner names of the tree's DashTestFramework tests."""
    functional = tree / "src/test/functional"
    dtf = {p.stem for p in functional.glob("*.py") if DTF.search(p.read_text(encoding="utf8"))}
    return [s for s in scripts if stem(s) in dtf]


FAILED = re.compile(r"^\d+/\d+ - (?P<name>\S+\.py(?: .*?)?) failed, Duration: \d+ s$")
SUMMARY = re.compile(r"^TEST\s*\|\s*STATUS\s*\|")


def failure_sections(text):
    """{runner name: its part of test_runner.py's output}: the failed test's stdout and stderr,
    up to the next failure or the summary table."""
    sections, name = {}, None
    for line in text.splitlines():
        m = FAILED.match(line.strip())
        if m:
            name = " ".join(m.group("name").split())
            sections[name] = []
        elif SUMMARY.match(line.strip()):
            name = None
        elif name:
            sections[name].append(line)
    return {n: "\n".join(lines) for n, lines in sections.items()}


FRAME = re.compile(r'^\s*File "(?P<file>[^"]+)", line (?P<line>\d+), in (?P<fn>\S+)\n(?P<code>.*)$', re.M)
# The messages main() logs just before the traceback of the exception that failed the test
# (test_framework.py). A traceback after them (stop_nodes() on the way out) is a consequence.
CAUSE = re.compile(r"\(ERROR\): (?:JSONRPC error|Assertion failed|Key error|Called Process failed|"
                   r"Unexpected exception caught during testing)")
LOG_LINE = re.compile(r"^\S*\d{4}-\d\d-\d\dT\S+ ", re.M)
OPTION_REFUSED = re.compile(r"(-[a-z0-9]+) is not supported by rdashd yet \(")
METHOD_NOT_FOUND = "Method not found (-32601)"
# `.getnetworkinfo(`, or TestNode's wrappers' `self.__getattr__('createwallet')(`.
RPC_CALL = re.compile(r"\.(?:__getattr__\(['\"])?(?P<method>[a-z][a-z0-9_]*)(?:['\"]\))?\(")
RPC_PROXY = ("coverage.py", "authproxy.py")
# The line Python 3.11+ prints under a frame's code: `~` under a call's callee, `^` under its
# arguments.
MARKER = re.compile(r"^\s*[~^]+\s*$")
LAMBDA = re.compile(r"\blambda\b[^:]*:")
# A test line that asserts a peer count: the observer is one more peer of node 0's, so such an
# assertion fails because of the variant, not rdashd (DEC-451).
PEER_COUNT = re.compile(r"getconnectioncount\(|len\([^)]*getpeerinfo\(\)|\[['\"]connections")
# A test's RPC to a node that is not running: in the observer variant, the observer a test stopped
# without knowing it (the framework restarts it with node 0; this is the backstop).
NO_RPC = "Error: no RPC connection"
# Errors of an RPC's connection, not of what the node answered: these, and any http.client exception.
TRANSPORT = {
    "ConnectionError", "ConnectionRefusedError", "ConnectionResetError", "ConnectionAbortedError",
    "BrokenPipeError", "RemoteDisconnected", "HTTPException", "IncompleteRead", "BadStatusLine",
    "CannotSendRequest", "ResponseNotReady", "ImproperConnectionState",
}
# Exceptions of the process and transport around a node, not of what a node answered: the harness's.
# Any other exception in a test-script frame (an assertion, an RPC error, a KeyError, TypeError,
# ValueError or IndexError on an RPC result) is the test meeting an answer it did not expect.
INFRASTRUCTURE = TRANSPORT | {"FailedToStartError", "CalledProcessError", "OSError", "FileNotFoundError",
                              "PermissionError"}
# The Core harness's line (rust_nodes.RPC_FAILURE) when the RPC that failed the test was to an
# rdashd node whose process had exited by then (DEC-457): a transport error is then rdashd's.
RDASHD_GONE = re.compile(r"rdashd RPC failure: node \d+ exited -?\d+")
# wait_until() raises "AssertionError: Predicate ... not true after N seconds", and the predicate's
# source is multi-line, so the exception line itself shows only its start.
# rust_nodes.TestTimeout is RDASHD_TEST_TIMEOUT's; authproxy turns a socket timeout into a -344
# JSONRPCException ("'<method>' RPC took longer than ...").
TIMEOUTS = ("wait_until() failed", "AssertionError: Predicate '", "timed out", "Timeout", "TestTimeout",
            "RPC took longer than")
# What may mean that an rdashd node crashed: in a failed test's output (exit codes, a node that
# went away under an RPC: any TRANSPORT error, or a refused connection) or in its nodes' stderr. Such tests are listed in the run's untracked
# report (`possible_crashes`) and their datadirs kept for triage: a crash may be security-relevant,
# so the committed passlist names a class and a test line and nothing more.
CRASH = re.compile(r"panicked at|exit code \((?:-\d+|101)\)|non-zero exit code|exited with status (?:-\d+|101)|"
                   r"Segmentation fault|SIGABRT|the rdashd observer exited|ConnectionRefusedError|"
                   # TestNode.stop_node logs CannotSendRequest after an RPC that timed out: shutdown noise.
                   r"http\.client\.(?!CannotSendRequest)\w+|" + "|".join(sorted(TRANSPORT - {"CannotSendRequest"})))


def cause_traceback(text):
    """The frames and the exception line of the traceback that failed the test: the one after
    main()'s last CAUSE message, or the last one in `text` if there is none. None if absent."""
    causes = list(CAUSE.finditer(text))
    header = "Traceback (most recent call last):"
    start = text.find(header, causes[-1].end()) if causes else text.rfind(header)
    if start < 0:
        return None
    body = text[start:]
    following = LOG_LINE.search(body)  # the traceback ends at the next log line
    body = body[:following.start()] if following else body
    frames = list(FRAME.finditer(body))
    if not frames:
        return None
    tail = body[frames[-1].end():]
    exc = next((l.strip() for l in tail.splitlines() if l.strip() and not l.startswith(" ")), "")
    return frames, exc


def test_frame(frames):
    """The innermost frame in a test script (not the framework), or None."""
    return next((f for f in reversed(frames) if Path(f.group("file")).parent.name == "functional"), None)


def test_location(frames):
    """`script.py:line` of test_frame: stable for a given tree, unlike the values an assertion
    prints."""
    f = test_frame(frames)
    return f"{Path(f.group('file')).name}:{f.group('line')}" if f else "no test frame"


def marker_span(frame):
    """(start, paren, end) columns of the `~`/`^` line Python prints under a frame's code, or None.
    `paren` is the first `^` after a `~` (a call's `(`), else None."""
    rest = frame.string[frame.end():].split("\n", 2)
    line = rest[1] if len(rest) > 1 else ""
    if not MARKER.match(line):
        return None
    start, end = len(line) - len(line.lstrip()), len(line.rstrip()) - 1
    paren = line.find("~^", start)
    return start, (paren + 1 if paren >= 0 else None), end


def paren_depths(code):
    """The bracket depth at each column of `code`, outside string literals."""
    depths, depth, quote = [], 0, None
    for i, ch in enumerate(code):
        depths.append(depth)
        if quote:
            if ch == quote and code[i - 1] != "\\":
                quote = None
        elif ch in "'\"":
            quote = ch
        elif ch in "([{":
            depth += 1
        elif ch in ")]}":
            depth -= 1
    return depths


def failed_call(frame):
    """The RPC the frame's code line calls when it fails: the call at the traceback's marker (its
    `(` where `~` turns to `^`, else the outermost call inside the marked span), otherwise the
    outermost call on the line (in a lambda frame, in the lambda's body). Of calls at the same
    depth (a chain), the last."""
    code = frame.group("code")
    calls = [(m.end() - 1, m.group("method")) for m in RPC_CALL.finditer(code)]
    lo, hi = 0, len(code)
    if frame.group("fn") == "<lambda>" and (body := LAMBDA.search(code)):
        lo = body.end()
    span = marker_span(frame)
    if span:
        start, paren, end = span
        hit = [name for col, name in calls if col == paren]
        if hit:
            return hit[0]
        lo, hi = max(lo, start), min(hi, end + 1)
    inside = [(col, name) for col, name in calls if lo <= col < hi] or calls
    if not inside:
        return None
    depths = paren_depths(code)
    least = min(depths[col] for col, _ in inside)
    return [name for col, name in inside if depths[col] == least][-1]


def rpc_method(frames):
    """The RPC named by the frame that calls into the RPC proxy (coverage.py, authproxy.py)."""
    for caller, callee in zip(frames, frames[1:]):
        if Path(callee.group("file")).name in RPC_PROXY:
            return failed_call(caller)
    return None


def classify_failure(text, observer=False):
    """(class, detail) for a failed test's output (FAILURE_CLASSES). The detail is a name (an
    option, an RPC) or a test line, never an exception or its message. A failure with no test
    frame (setup in the framework) or of INFRASTRUCTURE is the harness's, but for a TRANSPORT
    error on an RPC to an rdashd node that had exited (RDASHD_GONE); any other exception raised
    through a test line is a divergence. With `observer`, a failed assertion whose test
    line asserts a peer count (a wait on one included), or an RPC to a node that is not running,
    is the harness's."""
    options = sorted(set(OPTION_REFUSED.findall(text)))
    if options:
        return "unimplemented-option", " ".join(options)
    tb = cause_traceback(text)
    if tb is None:
        return "harness", "no traceback"
    frames, exc = tb
    line = test_frame(frames)
    where = test_location(frames)
    if METHOD_NOT_FOUND in exc:
        return "unimplemented-rpc", rpc_method(frames) or where
    qualified = exc.split(":", 1)[0]
    kind = qualified.rsplit(".", 1)[-1]  # test_framework.authproxy.JSONRPCException
    transport = kind in TRANSPORT or qualified.startswith("http.client.")
    if observer and kind == "AssertionError":
        if NO_RPC in exc or (line and PEER_COUNT.search(line.group("code"))):
            return "harness", where
    if any(t in exc for t in TIMEOUTS):
        return "timeout", where
    if transport and RDASHD_GONE.search(text):
        return "divergence", where
    if line is None or transport or kind in INFRASTRUCTURE:
        return "harness", where
    return "divergence", where


NO_RDASHD = {"status": "skip", "detail": "no rdashd node"}


def mixed_a_masks(names, observer):
    """{RDASHD_NODES mask: its `names`}: MIXED_A_MASK, or "" for MIXED_A_OBSERVER_ONLY's in the observer variant."""
    masks = {}
    for name in names:
        solo = observer and name.split(" ", 1)[0] in MIXED_A_OBSERVER_ONLY
        masks.setdefault("" if solo else MIXED_A_MASK, []).append(name)
    return masks


def mixed_a_entries(results, sections, starts, observer=False):
    """The passlist's entries for test_runner.py's `results`: {name: {"status", and for a failure
    "class" and "detail", for a skip "detail"}}. `starts` is count_starts' {name: rdashd starts}.
    A test that started no rdashd node is a skip whatever its result: mode A left it all dashd (it
    has no node besides node 0 and the masternodes), so it says nothing about rdashd."""
    out = {}
    for name, result in sorted(results.items()):
        if result == "Skipped":
            out[name] = {"status": "skip", "detail": "skipped by the test"}
        elif not starts[name]:
            out[name] = dict(NO_RDASHD)
        elif result == "Passed":
            out[name] = {"status": "pass"}
        else:
            cls, detail = classify_failure(sections.get(name, ""), observer)
            out[name] = {"status": "fail", "class": cls, "detail": detail}
    return out


def render_entry(entry):
    """`fail timeout x.py:3`, `pass`, or `(absent)`."""
    if entry is None:
        return "(absent)"
    return " ".join(str(entry[k]) for k in ("status", "class", "detail") if k in entry)


def mixed_a_diff(old, new):
    """Human lines for every test whose entry differs between two passlists' `tests`."""
    lines = []
    for name in sorted(set(old) | set(new)):
        a, b = old.get(name), new.get(name)
        if a != b:
            lines.append(f"{name}: {render_entry(a)} -> {render_entry(b)}")
    return lines


def mixed_a_totals(tests):
    """Counts of passes, skips and each failure class (a failure counts under its class)."""
    counts = Counter(t.get("class", t["status"]) for t in tests.values())
    return {k: counts[k] for k in ("pass", "skip", *FAILURE_CLASSES)}


def failed_datadirs(sections):
    """{runner name: the datadir test_runner.py left} for the failed tests' `sections`."""
    dirs = {}
    for name, text in sections.items():
        m = DATADIR.search(text)
        if m:
            dirs[name] = Path(m.group(1))
    return dirs


def keep_crashed(tmpdir, evidence, names, keep=(), named=None, keep_all=False):
    """Move each test datadir test_runner.py left (a failed test's) whose nodes' stderr matches
    CRASH, or that is a datadir of a test in `keep` (runner names: an RPC to an rdashd that
    exited, a node that exited non-zero at stop), or with `keep_all` every one left, into a fresh
    directory under `evidence` (mode 700), for private triage; returns the runner names (of
    `names`) of the tests moved. `named` ({datadir: runner name}, from failed_datadirs) names a
    datadir exactly; any other is named by its script stem (`<script stem>_<portseed>`)."""
    named = {Path(d).resolve(): n for d, n in (named or {}).items()}
    kept = []
    for testdir in sorted(Path(tmpdir).glob("test_runner_*/*/")):
        here = testdir.resolve()
        stderr = (f.read_text(encoding="utf8", errors="replace") for f in testdir.glob("node*/stderr/*"))
        if keep_all or named.get(here) in keep or any(CRASH.search(text) for text in stderr):
            evidence.mkdir(parents=True, exist_ok=True)
            os.chmod(evidence, 0o700)
            shutil.move(testdir, tempfile.mkdtemp(prefix=f"{testdir.name}-", dir=evidence))
            script = testdir.name.rsplit("_", 1)[0]
            kept.extend([named[here]] if here in named else [n for n in names if stem(n) == script])
    return sorted(set(kept))


# ---- process groups and SIGTERM --------------------------------------------------------------

# Seconds a stopped run's process group gets between SIGTERM and SIGKILL. g2-at gives g2 longer
# (G2AT_TERM_GRACE), so g2 has stopped its runner and released the port lock before g2-at moves on.
RUNNER_TERM_GRACE = 60
TERMINATED = 143


class Terminated(Exception):
    """A SIGTERM, inside `terminable`."""


@contextlib.contextmanager
def terminable():
    """For the block, a SIGTERM raises Terminated (from the main thread; elsewhere nothing changes)."""
    if threading.current_thread() is not threading.main_thread():
        yield
        return

    def handler(*_):
        raise Terminated()
    previous = signal.signal(signal.SIGTERM, handler)
    try:
        yield
    finally:
        signal.signal(signal.SIGTERM, previous)


def group_gone(proc, wait):
    """Whether `proc`'s process group empties within `wait` seconds (`proc` itself reaped)."""
    deadline = time.monotonic() + wait
    while True:
        proc.poll()
        try:
            os.killpg(proc.pid, 0)
        except ProcessLookupError:
            return True
        if time.monotonic() >= deadline:
            return False
        time.sleep(0.2)


def stop_group(proc, grace):
    """SIGTERM `proc`'s process group, SIGKILL whatever of it is left after `grace` seconds, and
    return once the group is gone and `proc` reaped. Further SIGTERMs wait meanwhile."""
    main = threading.current_thread() is threading.main_thread()
    previous = signal.signal(signal.SIGTERM, signal.SIG_IGN) if main else None
    try:
        for sig, wait in ((signal.SIGTERM, grace), (signal.SIGKILL, 10)):
            try:
                os.killpg(proc.pid, sig)
            except ProcessLookupError:
                break
            if group_gone(proc, wait):
                break
        proc.wait()
    finally:
        if main:
            signal.signal(signal.SIGTERM, previous)


def run_group(cmd, out, grace, **kwargs):
    """`cmd` in a session of its own, stdout and stderr to `out`; its status. If anything (a SIGTERM
    under `terminable`, a Ctrl-C) interrupts the wait, its whole process group is stopped first."""
    proc = None
    try:
        proc = subprocess.Popen(cmd, stdout=out, stderr=subprocess.STDOUT, start_new_session=True, **kwargs)
        return proc.wait()
    except BaseException:
        if proc is not None:
            stop_group(proc, grace)
        raise


def stops_on_sigterm(run):
    """`run(args)` with a SIGTERM raising Terminated inside it; 143 for one, after `run`'s own
    cleanup (its runner's group stopped, its locks released)."""
    @functools.wraps(run)
    def wrapped(args):
        try:
            with terminable():
                return run(args)
        except Terminated:
            print(f"{run.__name__.replace('_', '-')}: terminated (SIGTERM)", file=sys.stderr)
            return TERMINATED
    return wrapped


def run_runner(tree, env, tmpdirprefix, jobs, names, log, evidence, inspect=None, failed_evidence=None, nocleanup=False):
    """test_runner.py over `names`, their datadirs in a fresh directory under `tmpdirprefix` that
    is removed afterwards, except for keep_crashed's datadirs (into `evidence`) and, with
    `failed_evidence`, every other datadir the run left (into `failed_evidence`); returns (results,
    failure sections, the kept datadirs' names).
    `inspect`, if given, is called with the failed tests' {name: datadir} and the sections before
    any datadir moves or goes."""
    Path(tmpdirprefix).mkdir(mode=0o700, parents=True, exist_ok=True)
    tmpdir = tempfile.mkdtemp(prefix="mixed-a-", dir=tmpdirprefix)
    cmd = [sys.executable, str(tree / "src/test/functional/test_runner.py"), f"--jobs={jobs}",
           f"--tmpdirprefix={tmpdir}", *(["--nocleanup"] if nocleanup else []), *selection(names)]
    try:
        with open(log, "w") as f:
            run_group(cmd, f, RUNNER_TERM_GRACE, env=env)
        text = log.read_text(encoding="utf8", errors="replace")
        sections = failure_sections(text)
        dirs = failed_datadirs(sections)
        failed, unplaced = {Path(p).resolve() for p in dirs.values()}, {stem(n) for n in sections if n not in dirs}
        passed = [d for d in (sorted(Path(tmpdir).glob("test_runner_*/*/")) if nocleanup else ())
                  if d.resolve() not in failed and d.name.rsplit("_", 1)[0] not in unplaced]
        if inspect:
            inspect(dirs, sections, passed) if nocleanup else inspect(dirs, sections)
        for d in passed: shutil.rmtree(d, ignore_errors=True)
        keep = {n for n in dirs if RDASHD_GONE.search(sections[n]) or STOP_EXIT.search(sections[n])}
        named = {d: n for n, d in dirs.items()}
        kept = keep_crashed(tmpdir, evidence, names, keep, named)
        if failed_evidence:
            kept = sorted({*kept, *keep_crashed(tmpdir, failed_evidence, names, named=named, keep_all=True)})
    finally:
        shutil.rmtree(tmpdir, ignore_errors=True)
    results = parse_runner_output(text)
    names = expand_selected(names, results)
    missing = [n for n in names if n not in results]
    if missing:
        sys.exit(f"test_runner.py reported no result for {missing}; see {log}")
    return results, sections, kept



def merge_rerun(rerun, started, committed=None):
    """The rerun entries that may replace the first run's, and the names whose rerun may not. A
    rerun that started no rdashd node says nothing about rdashd, so the test keeps its first
    entry, unless the rerun gives back a `committed` "no rdashd node" (DEC-457)."""
    committed = committed or {}
    held = sorted(n for n in rerun if n not in started and not rerun[n] == committed.get(n) == NO_RDASHD)
    return {n: e for n, e in rerun.items() if n not in held}, held


def confirm(committed, first, rerun):
    """BL-392: the entries after a confirming rerun of the tests whose first entry differs from the
    committed one, and {name: outcome}. A rerun that gives the committed entry back means the
    change was a flake ("flaky"), and the committed entry stays. Otherwise the rerun's entry
    stands: "confirmed" if it repeats the first run's, "unstable" if it differs from both."""
    entries, outcome = dict(first), {}
    for name, entry in sorted(rerun.items()):
        entries[name] = entry
        if entry == committed[name]:
            outcome[name] = "flaky"
        else:
            outcome[name] = "confirmed" if entry == first[name] else "unstable"
    return entries, outcome


def publish(path, text):
    """Write `path` atomically: a reader sees the old file or the whole new one."""
    partial = path.with_name(path.name + ".partial")
    partial.write_text(text)
    os.replace(partial, path)


@stops_on_sigterm
def mixed_a(args):
    if args.update and args.tests:
        sys.exit("mixed-a: --update needs a complete run (no test names)")
    # Before the export relinks any binaries: another tree than MIXED_A_RELEASE's is a broken run.
    tag = tag_of(args.core, args.branch)
    if tag != f"v{MIXED_A_RELEASE}":
        print(f"mixed-a: {args.branch} starts from {tag}, but mode A runs dashd {MIXED_A_RELEASE}",
              file=sys.stderr)
        return 2
    tree = build(args.core, args.work, args.pin, True, args.branch, MIXED_A_RELEASE)
    meta = json.loads((tree / "tree.json").read_text())
    # A tree without mode A's hooks runs every node on dashd, so every test would come out a
    # skip: that is a broken run (exit 2, no result), not a difference.
    missing = missing_hooks(tree)
    if meta["branch"] != args.branch or missing:
        print(f"mixed-a: the exported tree ({meta['branch']} {meta['commit']}) is not mode A's"
              f" ({args.branch}); missing: {', '.join(missing) or 'none'}", file=sys.stderr)
        return 2
    dtf = dtf_scripts(tree, scripts_of(tree))
    names = args.tests or dtf
    unknown = [n for n in names if n not in dtf]
    if unknown:
        sys.exit(f"not DashTestFramework tests at {args.pin}: {unknown}")
    kind = MIXED_A_OBS if args.observer else MIXED_A
    passlist = HERE / f"{kind}.json"
    # Read before the run: a bad committed file is a harness error (exit 1, no result written),
    # never a difference.
    committed = json.loads(passlist.read_text())["tests"] if passlist.exists() else {}
    rdashd, rdash_cli, stale = check_adaptations(tree, args.rdashd, args.rdash_cli, args.tmpdirprefix)
    out = Path(args.out)
    out.mkdir(parents=True, exist_ok=True)
    fd, starts_log = tempfile.mkstemp(prefix=f"rdashd-starts-{args.pin}-{kind}-", suffix=".log", dir=out)
    os.close(fd)
    starts_log = Path(starts_log)
    env = {**os.environ, "RDASHD": str(without_mnxcheck(rdashd, out)), "RDASH_CLI": str(rdash_cli), "RDASHD_NODES": MIXED_A_MASK,
           "RDASHD_STARTS": str(starts_log), "PYTHONPATH": str(pylib(args.work)),
           "TEST_RUNNER_PORT_MIN": str(MIXED_A_PORT_MIN), "RDASHD_OBSERVER": "1" if args.observer else "0"}
    crashes, dashd_only = set(), set()

    def one_pass(selected, jobs, log):
        starts_log.write_text("")
        results, sections, kept = {}, {}, set()
        for mask, group in mixed_a_masks(selected, args.observer).items():
            part = log if mask == MIXED_A_MASK else f"{log.removesuffix('.log')}-observer-only.log"
            found = run_runner(tree, {**env, "RDASHD_NODES": mask}, args.tmpdirprefix, jobs, group, out / part,
                               out / "possible-crashes")
            for into, got in zip((results, sections, kept), found):
                into.update(got)
        selected = expand_selected(selected, results)
        starts = count_starts(starts_log.read_text(encoding="utf8").splitlines(), results)
        crashes.update(n for n, text in sections.items() if CRASH.search(text))
        crashes.update(kept)
        dashd_only.update(n for n, r in results.items() if r == "Failed" and not starts[n])
        entries = mixed_a_entries(results, sections, starts, args.observer)
        # test_runner.py also runs the names `selected` prefixes: only `selected` are returned.
        return {n: e for n, e in entries.items() if n in selected}, {n for n in selected if starts.get(n)}

    held = set()  # names whose latest rerun started no rdashd node and was not taken

    def rerun(selected, log, committed=None):
        """`selected` run again alone; the entries that may replace the first run's (merge_rerun)."""
        entries, started = one_pass(selected, 1, log)
        entries, kept = merge_rerun(entries, started, committed)
        held.difference_update(entries)
        held.update(kept)
        return entries

    tests, _ = one_pass(names, args.jobs, f"runner-{args.pin}-{kind}.log")
    # A timeout may be the box's load: run each such test again, alone, before classifying it.
    again = [n for n, t in tests.items() if t.get("class") == "timeout"]
    if again:
        print(f"{kind}: rerunning {len(again)} timed-out test(s) alone: {', '.join(again)}", flush=True)
        tests.update(rerun(again, f"runner-{args.pin}-{kind}-rerun.log"))
    # BL-392: a change against the committed passlist stands only if a second run repeats it.
    # Run alone, like a timeout's rerun (D5).
    changed = sorted(n for n, e in tests.items() if n in committed and e != committed[n])
    outcome = {}
    if changed:
        print(f"{kind}: confirming {len(changed)} changed entr(y/ies): {', '.join(changed)}", flush=True)
        tests, outcome = confirm(committed, tests, rerun(changed, f"runner-{args.pin}-{kind}-confirm.log", committed))
        # merge_rerun held these back: the first run's change stands, unconfirmed.
        outcome.update({n: "unconfirmed" for n in changed if n not in outcome})
    starts_log.unlink()
    head = {"pin": args.pin, "mask": MIXED_A_MASK}
    if args.observer:
        head["observer"], head["observer_only"] = True, MIXED_A_OBSERVER_ONLY
    body = json.dumps({**head, "tests": tests}, indent=1, sort_keys=True) + "\n"
    run_meta = {"core_commit": meta["commit"], "branch": meta["branch"], "rdashd": str(rdashd),
                "complete": not args.tests, "reruns": again, "confirm": outcome,
                "rerun_without_rdashd": sorted(held), "possible_crashes": sorted(crashes),
                "dashd_only_failures": sorted(dashd_only)}
    (out / f"{kind}-{args.pin}.run.json").write_text(json.dumps(run_meta, indent=1) + "\n")
    if crashes:
        print(f"{kind}: possible rdashd crash in {', '.join(sorted(crashes))}: see the runner logs and"
              f" {out / 'possible-crashes'} (do not describe it in tracked text)")
    for name, result in outcome.items():
        print(f"{kind}: {name}: change {result}")
    for name in sorted(held):
        print(f"{kind}: {name}: rerun started no rdashd node; first entry kept")
    print(f"{kind} totals: " + ", ".join(f"{k} {v}" for k, v in mixed_a_totals(tests).items()))
    if args.tests:  # a partial run is compared on what it ran
        committed = {n: e for n, e in committed.items() if n in tests}
    diff = mixed_a_diff(committed, tests)
    for line in diff:
        print(f"{kind}: {line}")
    if args.update:
        publish(passlist, body)
        print(f"{kind}: wrote {passlist}")
    else:
        print(f"{kind}: {'DIFFERS from' if diff else 'same as'} {passlist.name}")
    # The result is published last: its presence says the run completed, so the nightly can tell
    # a difference (exit 1, result) from a broken run (no result).
    publish(out / f"{kind}-{args.pin}.json", body)
    return 1 if stale or (diff and not args.update) else 0


# ---- G2: one rdashd masternode (CH5) --------------------------------------------------------
#
# The LLMQ acceptance tests run with one masternode on rdashd and every other node on dashd
# (rust_nodes.py's role mask "mn:K"). Each test's entry says how far it got (STAGES) and, for a
# failure, its class and a stable detail; the committed g2-llmq.json is the default mask's
# complete run. `g2` diffs a run against it: a stage that goes down (or a pass that goes) is a
# regression, which --update never writes; a stage that goes up is progress.

G2 = "g2-llmq"
# The Core branch with the "mn:K" mask, the fresh-datadir and masternode-option hooks, the probe
# drop and skips, the test timeout and the DKG milestone test; node/func-compat-g2dkg-v2400 replayed
# onto v24.0.3.
G2_CORE_BRANCH = "node/func-compat-g2dkg-v2403"
G2_RELEASE = "24.0.3"
G2_DEFAULT_MN = 2
# v24.0 has no feature_llmq_is.py: its InstantSend LLMQ tests are is_retroactive and
# is_cl_conflicts, which stand in for it. feature_llmq_g2_dkg is the branch's own milestone: one
# llmq_test DKG with every member valid. p2p_platform_ban mines llmq_test_platform quorums and has
# one sign its platform-ban message. feature_llmq_rotation joins rotated llmq_test_dip0024 quorums;
# rpc_mnauth tests MNAUTH with rdashd as masternode 0. Every runner variant of these stems runs.
G2_STEMS = ("feature_llmq_simplepose", "feature_llmq_dkgerrors", "feature_llmq_signing",
            "feature_llmq_chainlocks", "feature_llmq_is_retroactive", "feature_llmq_is_cl_conflicts",
            "feature_llmq_g2_dkg", "feature_llmq_rotation", "p2p_platform_ban", "rpc_mnauth")
# The masternode stories' acceptance tests (US-MN-09, US-MN-11, US-MN-12, US-PLAT-01), which `g2` runs
# too and mixed-b's fallback does not. feature_llmq_singlenode has only two masternodes.
G2_STORY_STEMS = ("feature_llmq_data_recovery", "feature_llmq_evo", "feature_llmq_singlenode", "p2p_quorum_data",
                  "rpc_masternode")
G2_STEM_MN = dict.fromkeys(("rpc_mnauth", *G2_STORY_STEMS), 0)
G2_READY_LINE = "CActiveMasternodeManager::Init -- Checking inbound connection to"
G2_HOOKS = {
    "test/functional/test_framework/rust_nodes.py": (
        "MN_PREFIX", "FRESH_DATADIR", "MASTERNODE_ARGS", "RDASHD_PROBE_DROP", "RDASHD_TEST_TIMEOUT", "NODE_MARKER",
        "RDASHD_PROBE_SKIP", "PROBE_SKIPS", "MASTERNODE_DROPS"),
    "test/functional/test_framework/test_framework.py": (
        "masternodes(first=", "fresh_masternode", "arm_test_timeout", "quorum_dkgstatus"),
    "test/functional/test_framework/test_node.py": ("rust_args",),
}
G2_NODE_MARKER = "rdashd.node"
# BL-944: the confirm pass keeps every datadir it leaves that isn't a crash's (those stay in
# possible-crashes) here (mode 700), so a flake leaves its nodes' debug.logs; the parallel main
# pass does the same in G2_FAILED_MAIN. The timeout rerun keeps none. g2-at keeps each run's out
# dir; g2-nightly.sh prunes these two from all but its newest reports.
G2_FAILED_CONFIRM = "failed-confirm"
G2_FAILED_MAIN = "failed-main"
# The Core branch's adaptations for the rdashd masternode (rust_nodes.py), with their owners: every
# G2 run has them, and its report lists them.
G2_ADAPTATIONS = {
    "empty datadir, synced from node 0 (FRESH_DATADIR)": "CH5",
    "-spentindex dropped (MASTERNODE_DROPS)": "IX2",
}
# How far a test got: rdashd's node did not come up (start), DashTestFramework's setup failed
# (setup), run_test failed (run), the nodes failed to stop after run_test (stop), or it passed.
STAGES = ("start", "setup", "run", "stop", "pass")
# A failure with no traceback to place: never progress or a regression, and --update refuses it.
UNKNOWN = "unknown"
# A committed entry's known blocker past its current one: never compared, and kept when --update
# rewrites the entry, unless the entry now passes.
LATER = "later"
SHUTDOWN = re.compile(r"Unexpected exception caught during shutdown")
# An rdashd node that exits at init for anything but a refused option.
INIT_REFUSAL = "init-refusal"
# Apart from mixed-a's ports (MIXED_A_PORT_MIN) and the default 11000's, for test_runner's port
# seeds of up to ~150 tests each: p2p, rpc and tor ports from here, +10000 and +20000.
G2_PORT_MIN = 7300
# One g2 run at a time on those ports, whoever starts it (G2_PORT_LOCK overrides the path).
G2_PORT_LOCK = Path("/work/scratch/g2-at/g2-ports.lock")
G2_LOCK_WAIT = 7200
G2_LOCK_TIMEOUT = 75
NODE_EXITED = re.compile(r"\[node (\d+)\] dashd exited with status (-?\d+)")
RDASHD_EXITED = re.compile(r"rdashd RPC failure: node (\d+) exited (-?\d+)")
DURATION = re.compile(r"^(?P<name>\S+\.py(?: [^|]*?)?)\s*\|\s*\S+\s+(?:Passed|Failed|Skipped)\s*\|\s*(?P<secs>\d+) s")
TAIL = 30
# --probe-skip's names (rust_nodes.PROBE_SKIPS): an RPC, and a subcommand after a dot.
PROBE_SKIP_NAME = re.compile(r"[a-z]+(?:\.[a-z]+)?")
# rust_nodes.PROBE_SKIP_LOG.
PROBE_SKIP_FIRED = re.compile(r"rdashd probe skip: (\S+) on node (\d+)")
# rdashd's answer to a subcommand of an RPC family it serves only in part (`quorum dkgstatus`).
UNSERVED_SUBCOMMAND = "Must be a valid command (-8)"
SUBCOMMAND_CALL = re.compile(r"\.(?P<method>[a-z]+)\(['\"](?P<sub>[a-z]+)['\"]")


def g2_where(frames):
    """`script.py:line` of the test frame, or else `test_framework.py:<function>` of the innermost
    named framework frame (stable for a tree, unlike a framework line number)."""
    if test_frame(frames):
        return test_location(frames)
    f = next((f for f in reversed(frames)
              if Path(f.group("file")).name == "test_framework.py" and not f.group("fn").startswith("<")), None)
    return f"test_framework.py:{f.group('fn')}" if f else "no test frame"


def g2_stage(text):
    """The STAGES entry (or UNKNOWN) of a failed test's output."""
    tb = cause_traceback(text)
    if tb is None:
        return "stop" if STOP_EXIT.search(text) or SHUTDOWN.search(text) else UNKNOWN
    frames, exc = tb
    names = {f.group("fn") for f in frames}
    if "run_test" in names:
        return "run"
    if "shutdown" in names:
        return "stop"
    return "start" if exc.split(":", 1)[0].endswith("FailedToStartError") else "setup"


def exited_node(exc):
    """The index of the node a FailedToStartError line says exited, or None."""
    m = NODE_EXITED.search(exc)
    return int(m.group(1)) if m else None


def g2_entry(result, text, rdashd_nodes=()):
    """The committed entry of one test: status, stage, and for a failure its class and detail.
    `rdashd_nodes` are the indexes of the test's rdashd nodes: only their failure to start is
    INIT_REFUSAL; any other node's is the harness's."""
    if result == "Passed":
        return {"status": "pass", "stage": "pass"}
    if result == "Skipped":
        return {"status": "skip", "stage": "start", "detail": "skipped by the test"}
    stage = g2_stage(text)
    cls, detail = classify_failure(text)
    tb = cause_traceback(text)
    if tb and detail in ("no test frame", test_location(tb[0])):
        detail = g2_where(tb[0])
    if cls == "harness" and stage == "start" and tb and exited_node(tb[1]) in rdashd_nodes:
        cls = INIT_REFUSAL
    elif tb and UNSERVED_SUBCOMMAND in tb[1] and (call := unserved_subcommand(tb[0])):
        cls, detail = "unimplemented-rpc", call
    return {"status": "fail", "stage": stage, "class": cls, "detail": detail}


def unserved_subcommand(frames):
    """`quorum dkgstatus` for the frame that calls into the RPC proxy with a literal subcommand."""
    for caller, callee in zip(frames, frames[1:]):
        if Path(callee.group("file")).name in RPC_PROXY:
            m = SUBCOMMAND_CALL.search(caller.group("code"))
            return f"{m['method']} {m['sub']}" if m else None
    return None


def probe_list(value):
    """The sorted, deduplicated names of a comma list, each without leading dashes."""
    return sorted({o.strip().lstrip("-") for o in (value or "").split(",") if o.strip()})


def g2_render(entry):
    """`fail start unimplemented-option -masternodeblsprivkey`, `pass`, or `(absent)`."""
    if entry is None:
        return "(absent)"
    if entry["status"] == "pass":
        return "pass"
    return " ".join(str(entry[k]) for k in ("status", "stage", "class", "detail") if k in entry)


def g2_compare(old, new, complete=True):
    """(regressions, progress, changes): a line per test whose entry differs. A regression is a
    stage that went down, a pass that went, or (in a complete run) a committed test the run lacks.
    An UNKNOWN stage on either side is only a change."""
    rank = STAGES.index
    regressions, progress, changes = [], [], []
    for name in sorted(set(old) | set(new)):
        a, b = old.get(name), new.get(name)
        if a == b or (b is None and not complete):
            continue
        line = f"{name}: {g2_render(a)} -> {g2_render(b)}"
        if UNKNOWN in ((a or {}).get("stage"), (b or {}).get("stage")):
            changes.append(line)
        elif a is not None and (b is None or rank(b["stage"]) < rank(a["stage"])
                              or (a["status"] == "pass" and b["status"] != "pass")):
            regressions.append(line)
        elif a is not None and rank(b["stage"]) > rank(a["stage"]):
            progress.append(line)
        else:
            changes.append(line)
    return regressions, progress, changes


def tail(path, n=TAIL):
    lines = path.read_text(encoding="utf8", errors="replace").splitlines() if path.exists() else []
    return lines[-n:]


def first_failure(text):
    """The run report's account of a failed test's output: the exception line, where, the RPC and
    its error, the refused options and the exit statuses of nodes that went away."""
    out = {"refused_options": sorted(set(OPTION_REFUSED.findall(text)))}
    tb = cause_traceback(text)
    if tb:
        frames, exc = tb
        out.update(exception=exc, where=g2_where(frames))
        if "JSONRPCException" in exc.split(":", 1)[0]:
            out["rpc"] = {"method": rpc_method(frames), "error": exc.split(":", 1)[1].strip()}
    out["node_exits"] = {str(i): code for i, code in sorted(node_exits(text).items())}
    return out


def node_exits(text):
    """{node index: exit status} of the nodes a test's output says exited."""
    return {int(i): int(code) for i, code in NODE_EXITED.findall(text) + RDASHD_EXITED.findall(text)}


def rdashd_logs(datadir, text):
    """For each rdashd node (G2_NODE_MARKER) of a test's `datadir`: its index, exit status as the
    test's output gives it, and the tails of its stderr and debug.log."""
    exits = node_exits(text)
    nodes = []
    for node in sorted(Path(datadir).glob(f"node*/{G2_NODE_MARKER}")):
        index = int(node.parent.name.removeprefix("node"))
        stderr = [l for f in sorted(node.parent.glob("stderr/*")) for l in tail(f)]
        nodes.append({"node": index, "exit": exits.get(index), "stderr_tail": stderr[-TAIL:],
                      "debug_log_tail": tail(node.parent / "regtest/debug.log")})
    return nodes


def g2_mn_groups(names, default_mn):
    """[(mn, [names])] grouped by ordinal; G2_STEM_MN overrides only G2_DEFAULT_MN."""
    groups = {}
    for name in names:
        groups.setdefault(G2_STEM_MN.get(stem(name), default_mn) if default_mn == G2_DEFAULT_MN else default_mn, []).append(name)
    return list(groups.items())


def mn_log_ready(text):
    """Whether an rdashd debug.log shows CActiveMasternodeManager's READY check after its last ERROR."""
    lines = text.splitlines()
    errors = [i for i, l in enumerate(lines) if "CActiveMasternodeManager" in l and "ERROR" in l]
    return any(G2_READY_LINE in l for l in lines[errors[-1] + 1 if errors else 0:])


def rdashd_ready(datadir):
    """Whether any rdashd node (G2_NODE_MARKER) in `datadir` logged READY."""
    return any(mn_log_ready(p.read_text(encoding="utf8", errors="replace"))
               for m in sorted(Path(datadir).glob(f"node*/{G2_NODE_MARKER}")) if (p := m.parent / "regtest/debug.log").is_file())


def runner_durations(text):
    """{runner name: seconds} from test_runner.py's summary table."""
    return {" ".join(m.group("name").split()): int(m.group("secs"))
            for m in map(DURATION.match, (l.strip() for l in text.splitlines())) if m}


def render_g2_report(report):
    lines = [f"# {report['kind']}: rdashd as masternode {report['mn']} ({report['mask']})", "",
             f"Core `{report['branch']}` at `{report['core_commit']}`; rdashd `{report['rdashd']}`;"
             f" probe drop: {', '.join(report['probe_drop']) or 'none'};"
             f" probe skip: {', '.join(report['probe_skip']) or 'none'}.", "",
             "Adaptations on the rdashd masternode: "
             + "; ".join(f"{what} ({owner})" for what, owner in report["adaptations"].items()) + ".", "",
             f"Passed without a READY rdashd node: {', '.join(report.get('not_ready', ())) or 'none'}.", "",
             "| test | entry | runtime | first failure |", "|---|---|---|---|"]
    for name, t in sorted(report["tests"].items()):
        first = t.get("first_failure", {})
        what = first.get("exception", "").replace("|", "\\|")[:200]
        if t.get("probe_skips"):
            what += f" (skipped: {', '.join(t['probe_skips'])})"
        lines.append(f"| `{name}` | {g2_render(t['entry'])} | {t.get('runtime_s', '?')} s | {what} |")
    return "\n".join(lines) + "\n"


@contextlib.contextmanager
def port_lock(path, wait, poll=1.0):
    """An exclusive flock on `path` for the block: yields True once held, or False after `wait`
    seconds without it."""
    path.parent.mkdir(parents=True, exist_ok=True)
    with open(path, "a") as f:
        deadline = time.monotonic() + wait
        said = False
        while True:
            try:
                fcntl.flock(f, fcntl.LOCK_EX | fcntl.LOCK_NB)
                break
            except BlockingIOError:
                if time.monotonic() >= deadline:
                    yield False
                    return
                if not said:
                    print(f"g2: waiting for g2 port lock (held): {path}", file=sys.stderr, flush=True)
                    said = True
                time.sleep(max(0.0, min(poll, deadline - time.monotonic())))
        yield True


@stops_on_sigterm
def g2(args):
    path = Path(os.environ.get("G2_PORT_LOCK", G2_PORT_LOCK))
    wait = getattr(args, "lock_wait", G2_LOCK_WAIT)
    with port_lock(path, wait) as held:
        if not held:
            print(f"g2: the g2 port lock {path} was not free within {wait} s; nothing ran", file=sys.stderr)
            return G2_LOCK_TIMEOUT
        return g2_ports_held(args)


def g2_ports_held(args):
    drop, skip = probe_list(args.probe_drop), probe_list(args.probe_skip)
    bad = [n for n in skip if not PROBE_SKIP_NAME.fullmatch(n)]
    if bad:
        sys.exit(f"g2: --probe-skip names an RPC or RPC.subcommand, not {', '.join(bad)}")
    probe = drop or skip
    partial = bool(args.tests) or args.mn != G2_DEFAULT_MN
    if args.update and (partial or probe):
        sys.exit("g2: --update needs a complete run of the default mask without --probe-drop or --probe-skip")
    tag = tag_of(args.core, args.branch)
    if tag != f"v{G2_RELEASE}":
        print(f"g2: {args.branch} starts from {tag}, but G2 runs dashd {G2_RELEASE}", file=sys.stderr)
        return 2
    tree = build(args.core, args.work, args.pin, True, args.branch, G2_RELEASE)
    meta = json.loads((tree / "tree.json").read_text())
    missing = missing_hooks(tree, G2_HOOKS)
    if meta["branch"] != args.branch or missing:
        print(f"g2: the exported tree ({meta['branch']} {meta['commit']}) is not G2's ({args.branch});"
              f" missing: {', '.join(missing) or 'none'}", file=sys.stderr)
        return 2
    rust_nodes = (tree / "src/test/functional/test_framework/rust_nodes.py").read_text()
    unknown = [n for n in skip if f'"{n}":' not in rust_nodes]
    if unknown:
        print(f"g2: the tree's rust_nodes.PROBE_SKIPS has no {', '.join(unknown)}", file=sys.stderr)
        return 2
    scripts = scripts_of(tree)
    dtf = dtf_scripts(tree, scripts)
    names = args.tests or [s for s in dtf if stem(s) in G2_STEMS + G2_STORY_STEMS]
    unknown = [n for n in names if n not in dtf]
    if unknown:
        sys.exit(f"not DashTestFramework tests at {args.pin}: {unknown}")
    committed_path = HERE / f"{G2}.json"
    committed = json.loads(committed_path.read_text())["tests"] if committed_path.exists() else {}
    later = {n: e[LATER] for n, e in committed.items() if LATER in e}
    committed = {n: {k: v for k, v in e.items() if k != LATER} for n, e in committed.items()}
    rdashd, rdash_cli, stale = check_adaptations(tree, args.rdashd, args.rdash_cli, args.tmpdirprefix)
    kind = f"{G2}-probe" if probe else G2
    out = Path(args.out)
    out.mkdir(mode=0o700, parents=True, exist_ok=True)
    fd, starts_log = tempfile.mkstemp(prefix=f"rdashd-starts-{args.pin}-{kind}-", suffix=".log", dir=out)
    os.close(fd)
    starts_log = Path(starts_log)
    mask = f"mn:{args.mn}"
    env = {**os.environ, "RDASHD": str(without_mnxcheck(rdashd, out)), "RDASH_CLI": str(rdash_cli), "RDASHD_NODES": mask,
           "RDASHD_STARTS": str(starts_log), "PYTHONPATH": str(pylib(args.work)),
           "TEST_RUNNER_PORT_MIN": str(G2_PORT_MIN), "RDASHD_OBSERVER": "0",
           "RDASHD_PROBE_DROP": ",".join(drop), "RDASHD_PROBE_SKIP": ",".join(skip),
           "RDASHD_TEST_TIMEOUT": str(args.test_timeout)}
    report, no_rdashd, not_ready = {}, set(), set()

    def one_group(selected, jobs, log, mn, keep_failed=None):
        starts_log.write_text("")
        inspected, ready = {}, {}

        def inspect(dirs, sections, passed):
            inspected.update({n: rdashd_logs(d, sections[n]) for n, d in dirs.items()})
            for s, d in ((d.name.rsplit("_", 1)[0], d) for d in passed):
                if any(d.glob(f"node*/{G2_NODE_MARKER}")):
                    ready.setdefault(s, []).append(rdashd_ready(d))
        failed_evidence = out / keep_failed[0] if keep_failed else None
        results, sections, kept = run_runner(tree, {**env, "RDASHD_NODES": f"mn:{mn}"}, args.tmpdirprefix, jobs, selected,
                                             out / log, out / "possible-crashes", inspect, failed_evidence, nocleanup=True)
        if keep_failed:
            which = keep_failed[1]
            if kept:
                where = [d for d in (out / "possible-crashes", failed_evidence) if d.exists()]
                print(f"{kind}: kept the {which}'s datadirs of {', '.join(kept)} in "
                      f"{' and '.join(map(str, where))}", flush=True)
            if none := [n for n in selected if results[n] == "Failed" and n not in kept]:
                print(f"{kind}: {', '.join(none)} failed in the {which} and left no datadir", flush=True)
        starts = count_starts(starts_log.read_text(encoding="utf8").splitlines(), results)
        durations = runner_durations((out / log).read_text(encoding="utf8", errors="replace"))
        entries = {}
        for name in selected:
            not_ready.discard(name)
            if not starts[name] and results[name] != "Skipped":
                no_rdashd.add(name)
            elif results[name] == "Passed" and not (all(r := ready.get(stem(name), [])) and len(r) >= sum(
                    results[n] == "Passed" and starts[n] > 0 and stem(n) == stem(name) for n in results)) and not any(
                    n not in inspected and stem(n) == stem(name) for n in sections):
                not_ready.add(name)
            rdashd_nodes = {n["node"] for n in inspected.get(name, [])}
            entries[name] = g2_entry(results[name], sections.get(name, ""), rdashd_nodes)
            report[name] = {"entry": entries[name], "runtime_s": durations.get(name), **({"mn": mn} if mn != args.mn else {})}
            if name in sections:
                report[name]["first_failure"] = first_failure(sections[name])
                report[name]["rdashd_nodes"] = inspected.get(name, [])
                report[name]["probe_skips"] = sorted({f"{n} (node {i})" for n, i in PROBE_SKIP_FIRED.findall(sections[name])})
        return entries

    def one_pass(selected, jobs, log, keep_failed=None):
        groups = g2_mn_groups(selected, args.mn)
        return {k: v for mn, g in groups for k, v in one_group(g, jobs, log if mn == args.mn else log.replace(".log", f"-mn{mn}.log"), mn, keep_failed).items()}

    tests = one_pass(names, args.jobs, f"runner-{args.pin}-{kind}.log", (G2_FAILED_MAIN, "main pass"))
    again = [n for n, t in tests.items() if t.get("class") == "timeout"]
    if again:
        print(f"{kind}: rerunning {len(again)} timed-out test(s) alone: {', '.join(again)}", flush=True)
        tests.update(one_pass(again, 1, f"runner-{args.pin}-{kind}-rerun.log"))
    compare = not probe and args.mn == G2_DEFAULT_MN
    outcome = {}
    changed = sorted(n for n, e in tests.items() if compare and n in committed and e != committed[n])
    if changed:
        print(f"{kind}: confirming {len(changed)} changed entr(y/ies): {', '.join(changed)}", flush=True)
        first = dict(tests)
        tests, outcome = confirm(committed, first, one_pass(changed, 1, f"runner-{args.pin}-{kind}-confirm.log",
                                                            (G2_FAILED_CONFIRM, "confirm pass")))
    starts_log.unlink()
    run_meta = {"kind": kind, "mn": args.mn, "mask": mask, "core_commit": meta["commit"], "branch": meta["branch"],
                "rdashd": str(rdashd), "probe_drop": drop, "probe_skip": skip, "adaptations": G2_ADAPTATIONS, "complete": not args.tests, "reruns": again,
                "confirm": outcome, "no_rdashd": sorted(no_rdashd), "not_ready": sorted(not_ready), "tests": report}
    run_json = out / f"{kind}-{args.pin}.run.json"
    run_json.write_text(json.dumps(run_meta, indent=1, sort_keys=True) + "\n")
    run_json.chmod(0o600)
    (out / f"{kind}-{args.pin}.md").write_text(render_g2_report(run_meta))
    for name, result in outcome.items():
        print(f"{kind}: {name}: change {result}")
    for name, entry in sorted(tests.items()):
        print(f"{kind}: {name}: {g2_render(entry)}")
    if no_rdashd:
        print(f"{kind}: no rdashd start in {', '.join(sorted(no_rdashd))}: the tree's mask hook is broken",
              file=sys.stderr)
        return 2
    if not_ready:
        print(f"{kind}: rdashd never reached READY in {', '.join(sorted(not_ready))}", file=sys.stderr)
        return 2
    noted = {n: {**e, LATER: later[n]} if n in later and e.get("status") != "pass" else e for n, e in tests.items()}
    body = json.dumps({"pin": args.pin, "mask": mask, "tests": noted}, indent=1, sort_keys=True) + "\n"
    if not compare:
        print(f"{kind}: {'probe' if probe else 'non-default mask'} run, not compared with {committed_path.name}")
        publish(out / f"{kind}-{args.pin}.json", body)
        return 1 if stale else 0
    regressions, progress, changes = g2_compare(committed, tests, complete=not args.tests)
    for label, lines in (("REGRESSION", regressions), ("progress", progress), ("change", changes)):
        for line in lines:
            print(f"{kind}: {label}: {line}")
    unknown = sorted(n for n, e in tests.items() if e.get("stage") == UNKNOWN)
    if args.update and not regressions and not unknown:
        publish(committed_path, body)
        print(f"{kind}: wrote {committed_path}")
    elif args.update:
        print(f"{kind}: not updating {committed_path.name}: "
              + ("a regression is accepted by a reviewed edit only" if regressions
                 else f"no traceback places {', '.join(unknown)} (stage {UNKNOWN})"))
    else:
        print(f"{kind}: {'DIFFERS from' if regressions or progress or changes else 'same as'} {committed_path.name}")
    publish(out / f"{kind}-{args.pin}.json", body)
    differs = regressions or (unknown and args.update) or ((progress or changes) and not args.update)
    return 1 if stale or differs else 0


# ---- selftest --------------------------------------------------------------------------------

MIXED_B_CORE_BRANCH = "node/o12b-mixed-b10-v2407"
MIXED_B_RELEASE = "24.0.7"
MIXED_B_HOOKS = {
    **G2_HOOKS,
    "test/functional/test_framework/rust_nodes.py": (
        *G2_HOOKS["test/functional/test_framework/rust_nodes.py"], "RDASHD_ROLEPLAN", "RDASHD_MN_CAPS"),
    "test/functional/test_framework/test_framework.py": (
        *G2_HOOKS["test/functional/test_framework/test_framework.py"], "self.mixnet.start", "self.mixnet.finish",
        "self.mixnet.pacing_start", "self.mixnet.twins is None"),
    "test/functional/test_framework/coretwin.py": ("CoreTwin", '"none"', "Handoff", "-testquorumshares=", "before_restore",
                                                   "pacing_stop"),
    "test/functional/test_framework/mixnet.py": ("MIXNET_WATCH", "DigestCompare", "MIXNET_JUDGE", "MIXNET_OUT", "MIXNET_GATE",
                                                 "def mark(", "DkgPacing", "DkgPacingStop", "ProposalSkip",
                                                 "mixnet_drives_probes", "node0-restart.json", "--c4-cases"),
    "test/functional/rust_mixed_b_criteria.py": ("ProbeRecovery", "ProbeSkip", "DkgCase", "Proposal", "--dkg-cases"),
    "test/functional/rust_qm1b_interop.py": ("before_restore", "Received skShare", "mnauth", "wait_for_quorum_data"),
    "test/functional/test_runner.py": ("MIXED_B_C4_SCRIPTS",),
}
# O12b-6: mode B's committed passlist, for one caps set and, per preset (modeb<N> and
# alt<N>, DEC-2166's alternating rows; N is the masternode count its tests start with), its tests. Each entry is a test's runner status and, per
# criterion, the judge's verdict status, its counts (MIXED_B_COUNTS) and the run's provenance
# (mixed_b_provenance), plus the C3 probe kinds its obs.jsonl holds. C1's n_checked depends on the
# members the quorums draw, so its row lists the judge's floor for it (mixed_b_listed), and the DKGs
# judged. A run of a listed preset with those caps is compared with that preset's tests
# (mixed_b_compare); `--caps none` is a rehearsal, never compared.
MIXED_B = "mixed-b"
MIXED_B_PRESET = re.compile(r"(?:modeb|alt)[1-9][0-9]{0,2}")
MIXED_B_CAPS = "mn,qdata,sig,lock,gbt,dkg"
MIXED_B_RESULT = "mixed-b-result.json"
# b7's mixnet.py writes it when it restarted a node0 the test left stopped (DEC-2226); the row's
# optional note says so, and mixed_b_compare never compares the note.
NODE0_RESTART = "node0-restart.json"
NODE0_RESTART_NOTE = "judged after a node0 restart"
CRITERIA = ("C1", "C2", "C3", "C4", "C5", "C6")
CRITERIA_FAILURES = ("fail", "incomplete")
MIXED_B_COUNTS = ("n_checked", "n_dkgs")
PROBE_CAPS = {"recsig": "sig", "chainlock": "lock", "islock": "lock"}
# A run whose only difference is a criterion `fail` or `incomplete`: its own class, not a test
# failure (exit 1).
CRITERIA_EXIT = 3
# rust_mixed_b_criteria.py's opt-in for C4's DKG cases; the default mode B run never passes it
# (DEC-2163 B). `mixed-b --c4` (DEC-2296) runs only MIXED_B_C4_TEST, the driver with that option,
# whose mixnet.py then passes the judge --c4-cases; it needs the dkg cap, writes MIXED_B_C4_RESULT,
# is never compared with mixed-b.json and refuses --update and --tests. Its run fails when C4 is
# not judged (MIXED_B_C4_JUDGED). b7's test_runner.py lists the test only in MIXED_B_C4_LIST, outside
# ALL_SCRIPTS, so --extended and a positional rust_mixed_b_criteria.py never run it (DEC-2355 (4)).
MIXED_B_C4_OPTION = "--dkg-cases"
MIXED_B_C4_TEST = f"rust_mixed_b_criteria.py {MIXED_B_C4_OPTION}"
MIXED_B_C4_LIST = "MIXED_B_C4_SCRIPTS"
MIXED_B_C4_RESULT = "mixed-b-c4-result.json"
MIXED_B_C4_JUDGED = ("pass", *CRITERIA_FAILURES)
# The C4 cases a complete `--c4` run judges: dash-testkit's DkgCaseKind::ALL.
MIXED_B_C4_CASES = 7
# DEC-2355 (1): the driver's dkg_cases skips the cases ("Skipping C4") unless a masternode of each
# MIXED_B_C4_TARGETS impl takes them; `--c4` refuses such a run up front with c4_missing, that rule,
# over the masternodes' impls in the run (c4_targets). C4TargetsAgainstTheDriver holds the two equal.
MIXED_B_C4_TARGETS = ("rust", "dashd")
MASTERNODE_SLOT = re.compile(r"(?:reg|evo)\d+")
RUNNER_STATUS = {"Passed": "pass", "Failed": "fail", "Skipped": "skip"}


def mixed_b_preset(name):
    if not MIXED_B_PRESET.fullmatch(name):
        raise argparse.ArgumentTypeError(f"{name!r} is not modeb<N> or alt<N>")
    return name


def caps_key(caps):
    return ",".join(sorted(c for c in caps.split(",") if c and c != "none")) or "none"


def mixed_b_provenance(nodes, started):
    """`rust` when the test started rdashd beside a dashd of MIXED_B_RELEASE and nodes.json binds a
    Rust slot to a binary that is not Dash Core; `core` when that binary is Dash Core (--twin-dry-run); `dashd` otherwise."""
    if not started:
        return "dashd"
    try:
        binaries = nodes["run"]["binaries"]
        rust, core = binaries["rdashd"], binaries["dashd"]
        if not any(n["runs"] == "rust" for n in nodes["nodes"]):
            return "dashd"
        if not all(re.fullmatch(r"[0-9a-fA-F]{64}", b["sha256"]) for b in (core, rust)):
            return "dashd"
        if rust["sha256"].lower() == core["sha256"].lower() or rust["version"].startswith("Dash Core"):
            return "core"
        if (re.fullmatch(rf"Dash Core .*\bv{re.escape(MIXED_B_RELEASE)}", core["version"])
                and rust["version"].startswith("rdashd ")):
            return "rust"
    except (KeyError, TypeError, AttributeError):
        pass
    return "dashd"


def obs_probes(path):
    """The C3 probe kinds with a ProbeRecovery record in an obs.jsonl."""
    kinds = set()
    try:
        lines = path.read_text(errors="replace").splitlines()
    except OSError:
        return kinds
    for line in lines:
        if '"ProbeRecovery"' not in line:
            continue
        try:
            record = json.loads(line)
        except ValueError:
            continue
        if record.get("kind") == "ProbeRecovery" and record.get("probe") in PROBE_CAPS:
            kinds.add(record["probe"])
    return kinds


def mixed_b_entry(result, directory, started):
    """One test's passlist entry from its runner result and its copied-out artifacts."""
    entry = {"status": RUNNER_STATUS.get(result, "missing"), "criteria": {}, "probes": []}
    try:
        report = json.loads((directory / "criteria.json").read_text())["report"]
        rows = {}
        for row in report["criteria"]:
            name, status = row["criterion"], row["verdict"]["status"]
            keys = ["n_checked"]
            if name == "C1" and status != "incomplete":
                keys += ["n_dkgs", "n_checked_floor"]
            counts = {k: row[k] for k in keys}
            if (name not in CRITERIA or name in rows or status not in ("pass", "vacuous", "not-run", *CRITERIA_FAILURES)
                    or any(type(n) is not int or n < 0 for n in counts.values())):
                return entry
            rows[name] = {"status": status, **counts}
        if len(rows) != len(CRITERIA):
            return entry
    except (OSError, ValueError, KeyError, TypeError):
        return entry
    try:
        nodes = json.loads((directory / "nodes.json").read_text())
    except (OSError, ValueError):
        nodes = None
    origin = mixed_b_provenance(nodes, started)
    entry["criteria"] = {c: {**row, "provenance": origin} for c, row in rows.items()}
    entry["probes"] = sorted(obs_probes(directory / "obs.jsonl"))
    if (directory / NODE0_RESTART).is_file():
        entry["note"] = NODE0_RESTART_NOTE
    return entry


def mixed_b_class(entry):
    """`test` (the test did not pass or the judge gave no criteria), `criteria` (a criterion is
    `fail` or `incomplete`) or `pass`."""
    if entry is None or entry["status"] != "pass" or not entry["criteria"]:
        return "test"
    if any(row["status"] in CRITERIA_FAILURES for row in entry["criteria"].values()):
        return "criteria"
    return "pass"


def mixed_b_listed(entry):
    """The entry as the passlist keeps it: every count is a minimum for later runs, so C1's
    n_checked is the floor the judge gives for it."""
    c1 = dict(entry["criteria"]["C1"])
    c1["n_checked"] = min(c1["n_checked"], c1.pop("n_checked_floor"))
    return {**entry, "criteria": {**entry["criteria"], "C1": c1}}


def render_criteria(entry):
    rows = entry.get("criteria") or {}
    def counts(row):
        return ",".join(f"{row[k]}{unit}" for k, unit in zip(MIXED_B_COUNTS, ("", "dkgs")) if k in row)
    return " ".join(f"{c}={rows[c]['status']}/{counts(rows[c])}/{rows[c]['provenance']}"
                    for c in CRITERIA if c in rows) or "no criteria"


def mixed_b_compare(committed, run):
    """[(name, class, line)] for every difference between the committed and the run entries.
    `missing` is a committed test the run lacks, `unlisted` a run test the passlist lacks (whatever
    its criteria) and `test` a listed test that did not pass or has no criteria. Otherwise every
    field is compared: a criterion that is `fail` or `incomplete` in the run gives a `criteria` row
    and is left out of the status and count comparison, and any other difference (status, provenance, probes,
    a criterion added or lost, a count below the committed one) gives a `change` row. A run count
    at or above the committed one is not a difference."""
    out = []
    for name in sorted(set(committed) | set(run)):
        old, new = committed.get(name), run.get(name)
        if new is None:
            out.append((name, "missing", f"{name}: listed, not run"))
            continue
        if old is None:
            out.append((name, "unlisted", f"{name}: not listed: {new['status']} {render_criteria(new)}"))
            continue
        before, after = f"{old['status']} {render_criteria(old)}", f"{new['status']} {render_criteria(new)}"
        if mixed_b_class(new) == "test":
            out.append((name, "test", f"{name}: {before} -> {after}"))
            continue
        old_rows, new_rows = old.get("criteria", {}), new["criteria"]
        failed = sorted(c for c, row in new_rows.items() if row["status"] in CRITERIA_FAILURES)
        differs = old["status"] != new["status"] or old.get("probes", []) != new.get("probes", [])
        for c in sorted(set(old_rows) | set(new_rows)):
            a, b = old_rows.get(c), new_rows.get(c)
            counts = MIXED_B_COUNTS if c == "C1" else MIXED_B_COUNTS[:1]
            if (a is None or b is None or a["provenance"] != b["provenance"]
                    or (c not in failed and (a["status"] != b["status"]
                                             or any(b[k] < a[k] for k in counts)))):
                differs = True
        if failed:
            out.append((name, "criteria", f"{name}: {', '.join(failed)}: {before} -> {after}"))
        if differs:
            out.append((name, "change", f"{name}: {before} probes={','.join(old.get('probes', []))}"
                                        f" -> {after} probes={','.join(new['probes'])}"))
    return out


def rdashd_under_test(path):
    """What a mode B result says it ran: the rdashd binary's hash and the checkout's commit, `None`
    for a checkout with changes to tracked files."""
    with Path(path).open("rb") as exe:
        sha256 = hashlib.file_digest(exe, "sha256").hexdigest()
    clean = not git(RDC, "status", "--porcelain", "--untracked-files=no").strip()
    return {"sha256": sha256, "commit": git(RDC, "rev-parse", "HEAD").strip() if clean else None}


def c4_refused(c4_results, results):
    """Why the `--c4` results do not give C4 for the preset `results`, or None: each is complete,
    under the presets' caps, with MIXED_B_C4_TEST passed, no `fail` or `incomplete` criterion and C4
    passed on rdashd over every case, and all of them and the presets ran one rdashd at one commit."""
    for r in c4_results:
        entry = r["tests"].get(MIXED_B_C4_TEST)
        c4 = ((entry or {}).get("criteria") or {}).get("C4")
        if c4 is None:
            return f"{r['preset']}: no C4 verdict"
        if not r["complete"]:
            return f"{r['preset']}: incomplete run"
        if mixed_b_class(entry) != "pass" or c4["status"] != "pass":
            return f"{r['preset']}: {entry['status']}, {render_criteria(entry)}"
        if c4["provenance"] != "rust":
            return f"{r['preset']}: C4 passed on {c4['provenance']}"
        if c4["n_checked"] != MIXED_B_C4_CASES:
            return f"{r['preset']}: {c4['n_checked']} of {MIXED_B_C4_CASES} cases"
        if {r["caps"]} != {p["caps"] for p in results}:
            return f"{r['preset']}: caps {r['caps']} are not the presets'"
    ran = [r.get("rdashd") or {} for r in (*c4_results, *results)]
    if not all(b.get("commit") and b.get("sha256") for b in ran):
        return "a run does not name the commit of its rdashd"
    if len({b["commit"] for b in ran}) != 1:
        return "the runs are at different commits: " + ", ".join(sorted({b["commit"][:12] for b in ran}))
    if len({b["sha256"] for b in ran}) != 1:
        return "the runs used different builds of rdashd"
    return None


def stage_a(tests, required, caps, compared=True, c4=None):
    """The nightly's aggregate: per criterion, the required tests by outcome (`pass-rust`,
    `pass-<other provenance>`, a non-pass verdict status, `test-<runner status>` for a test that
    did not pass, or `missing`), the enabled and missing C3 probes, the blocking tests and the
    Stage-A line. READY needs complete runs compared with the passlist (`compared`), every
    required test present and passed with no `fail` or `incomplete` criterion, a `pass-rust` for
    every criterion and no missing enabled probe. `c4`, when given, is c4_refused's answer about the
    separate `--c4` runs: "" counts C4 from them, a reason refuses READY."""
    coverage = {}
    for c in CRITERIA:
        by = {}
        for name in required:
            entry = tests.get(name)
            row = (entry or {}).get("criteria", {}).get(c)
            if entry is not None and entry["status"] != "pass":
                key = f"test-{entry['status']}"
            elif row is None:
                key = "missing"
            elif row["status"] == "pass":
                key = f"pass-{row['provenance']}"
            else:
                key = row["status"]
            by.setdefault(key, []).append(name)
        coverage[c] = dict(sorted(by.items()))
    enabled = [p for p, cap in PROBE_CAPS.items() if cap in caps.split(",")]
    passed = [tests[name] for name in required if name in tests and tests[name]["status"] == "pass"]
    seen = {p for entry in passed for p in entry.get("probes", [])}
    missing = [p for p in enabled if p not in seen]
    covered = [c for c in CRITERIA if coverage[c].get("pass-rust") or (c == "C4" and c4 == "")]
    uncovered = [c for c in CRITERIA if c not in covered]
    blocking = {}
    for name in required:
        entry = tests.get(name)
        if entry is None:
            blocking[name] = "not run"
        elif entry["status"] != "pass" or not entry.get("criteria"):
            blocking[name] = f"test {entry['status']}" if entry["status"] != "pass" else "no criteria"
        else:
            failed = [f"{c} {row['status']}" for c, row in sorted(entry["criteria"].items())
                      if row["status"] in CRITERIA_FAILURES]
            if failed:
                blocking[name] = ", ".join(failed)
    ready = compared and bool(required) and not blocking and not uncovered and not missing and not c4
    listed = "; ".join(f"{c} " + ", ".join(f"{k} {len(v)}" for k, v in coverage[c].items()) for c in uncovered)
    line = (f"stage-a: {'READY' if ready else 'NOT READY'}; caps {caps}; {len(required)} required test(s);"
            f" Rust pass: {', '.join(covered) or 'none'}; not counted: {listed or 'none'};"
            f" missing probes: {', '.join(missing) or 'none'}")
    if blocking:
        line += "; blocking: " + "; ".join(f"{name} ({why})" for name, why in blocking.items())
    if c4 is not None:
        line += f"; C4 runs refused: {c4}" if c4 else "; C4 from the --c4 runs"
    if not required:
        line += "; no required tests"
    if not compared:
        line += f"; not compared with {MIXED_B}.json"
    aggregate = {"ready": ready, "caps": caps, "required": list(required), "coverage": coverage,
                 "probes": {"enabled": enabled, "missing": missing}, "blocking": blocking, "line": line}
    return aggregate if c4 is None else {**aggregate, "c4": {"counted": c4 == "", "refused": c4 or None}}


def stage_a_cmd(args):
    """stage_a over every listed preset's tests, named `<preset>/<test>`, from one result per
    preset; a preset without a compared, complete result leaves the aggregate not compared."""
    try:
        results = [json.loads(Path(r).read_text()) for r in args.result]
        c4_results = [json.loads(Path(r).read_text()) for r in args.c4_result or ()]
        passlist = json.loads((HERE / f"{MIXED_B}.json").read_text())
    except (OSError, ValueError) as e:
        print(f"stage-a: no result: {e}", file=sys.stderr)
        return 2
    presets = [r["preset"] for r in results]
    if twice := sorted({p for p in presets if presets.count(p) > 1}):
        print(f"stage-a: no result: more than one result for {', '.join(twice)}", file=sys.stderr)
        return 2
    required = sorted(f"{preset}/{name}" for preset, tests in passlist["presets"].items() for name in tests)
    tests = {f"{r['preset']}/{name}": e for r in results for name, e in r["tests"].items()}
    compared = {r["preset"] for r in results if r["compared"] and r["complete"]} >= set(passlist["presets"])
    caps = ",".join(sorted({r["caps"] for r in results})) if results else passlist["caps"]
    c4 = (c4_refused(c4_results, results) or "") if c4_results else None
    aggregate = stage_a(tests, required, caps, compared, c4)
    publish(Path(args.write), json.dumps(aggregate, indent=1, sort_keys=True) + "\n")
    print(aggregate["line"])
    return 0


def c4_targets(roles, twin_dry_run):
    """Each masternode slot of the RolePlan `roles` and the impl it runs: under --twin-dry-run
    Dash Core's binaries run the Rust slots."""
    return {s["slot"]: "dashd" if twin_dry_run else s["runs"]
            for s in roles["slots"] if MASTERNODE_SLOT.fullmatch(s["slot"])}


def c4_missing(targets):
    return [impl for impl in MIXED_B_C4_TARGETS if impl not in targets.values()]


def build_tools():
    subprocess.run(["nice", "-n", "10", "cargo", "build", "--locked", "-p", "dash-testkit", "--bins",
                    "-p", "dash-conformance"], cwd=RDC, check=True)


def role_plan(args, stdout):
    subprocess.run([RDC / "target/debug/mixnet-plan", "--preset", args.preset, "--caps", args.caps,
                    "--context", "regtest"], check=True, stdout=stdout)


def c4_refusal(args):
    if args.update:
        return f"--c4 is never compared with {MIXED_B}.json and takes no --update"
    if args.tests is not None:
        return f"--c4 runs only {MIXED_B_C4_TEST!r} and takes no --tests"
    if "dkg" not in caps_key(args.caps).split(","):
        return "--c4 needs the dkg cap"
    build_tools()
    with tempfile.TemporaryFile("w+") as f:
        role_plan(args, f)
        f.seek(0)
        roles = json.load(f)
    if missing := c4_missing(c4_targets(roles, args.twin_dry_run)):
        run = [f"caps {caps_key(args.caps)}"] if "mn" not in caps_key(args.caps).split(",") else []
        run += ["--twin-dry-run"] if args.twin_dry_run else []
        note = f" ({', '.join(run)})" if run else ""
        return f"preset {args.preset}{note} has no {' or '.join(missing)} masternode for the C4 cases"
    return None


@stops_on_sigterm
def mixed_b(args):
    if args.c4 and (why := c4_refusal(args)):
        sys.exit(f"mixed-b: {why}")
    tag = tag_of(args.core, MIXED_B_CORE_BRANCH)
    if tag != f"v{MIXED_B_RELEASE}":
        print(f"mixed-b: {MIXED_B_CORE_BRANCH} starts from {tag}, but mode B runs dashd {MIXED_B_RELEASE}",
              file=sys.stderr)
        return 2
    with port_lock(Path(os.environ.get("G2_PORT_LOCK", G2_PORT_LOCK)), G2_LOCK_WAIT) as held:
        if not held:
            print("mixed-b: timed out waiting for the G2 port lock", file=sys.stderr)
            return 1
        passlist = json.loads((HERE / f"{MIXED_B}.json").read_text())
        if args.update:  # a preset's first accepted run adds it
            passlist["presets"].setdefault(args.preset, {})
        listed = passlist["presets"].get(args.preset)
        compared = (not args.c4 and not args.twin_dry_run and listed is not None
                    and caps_key(args.caps) == caps_key(passlist["caps"]))
        if args.update and not compared:
            sys.exit(f"mixed-b: --update needs --caps {passlist['caps']} on rdashd")
        tree = build(args.core, args.work, args.pin, True, MIXED_B_CORE_BRANCH, MIXED_B_RELEASE)
        missing = missing_hooks(tree, MIXED_B_HOOKS)
        if missing:
            print(f"mixed-b: missing hooks: {', '.join(missing)}", file=sys.stderr)
            return 1
        scripts = scripts_of(tree, MIXED_B_C4_LIST) if args.c4 else scripts_of(tree)
        if args.c4:
            names = [MIXED_B_C4_TEST]
        elif args.tests is not None:
            names = args.tests.split(",")
        elif listed:
            names = sorted(listed)
        else:
            names = [s for s in scripts if stem(s) in G2_STEMS or s == "feature_llmq_signing.py"]
        if (not names or set(names) - set(scripts)
                or (not args.c4 and any(MIXED_B_C4_OPTION in n.split() for n in names))):
            print(f"mixed-b: invalid test selection: {names}", file=sys.stderr)
            return 1
        out = Path(args.out).resolve()
        out.mkdir(parents=True, exist_ok=True)
        build_tools()
        bins = RDC / "target/debug"
        plan = out / "plan.json"
        with plan.open("w") as f:
            role_plan(args, f)
        roles = json.loads(plan.read_text())
        needs_rust = any(s["runs"] == "rust" for s in roles["slots"])
        seam = any(s["twin"] for s in roles["slots"]) and "qdata" not in roles["caps"]
        if seam and args.twin_dry_run:
            sys.exit("mixed-b: the seam load needs rdashd; a twin dry run needs qdata")
        tools = {name: bins / name for name in ("mixnet-plan", "mixnet-watch", "mixnet-judge", "dash-conformance")}
        if seam:
            subprocess.run(["nice", "-n", "10", "cargo", "build", "--locked", "-p", "rdashd", "--bin", "rdashd",
                            "--features", "test-hooks"], cwd=RDC, check=True)
        test_hooks = ran = None
        if needs_rust and not args.twin_dry_run:
            tools["rdashd"] = Path(args.rdashd)
            ran = rdashd_under_test(args.rdashd)
            has_test_hooks = "-testquorumshares=" in subprocess.check_output([args.rdashd, "-help-debug"], text=True)
            if seam and not has_test_hooks:
                sys.exit("mixed-b: selected rdashd lacks -testquorumshares (test-hooks)")
            test_hooks = "yes" if has_test_hooks else "no"
        with (out / "binaries.sha256").open("w") as hashes:
            for name, path in tools.items():
                with path.open("rb") as exe:
                    print(hashlib.file_digest(exe, "sha256").hexdigest(), name, sep="  ", file=hashes)
            if test_hooks is not None:
                print(f"# test-hooks: {test_hooks}", file=hashes)
        starts = out / "rdashd-starts.log"
        starts.write_text("")
        # The exported links and their targets run the same release. Distinct path strings
        # preserve the framework's per-binary role selection and RDASHD_STARTS accounting.
        rdashd = tree / "build/src/dashd" if args.twin_dry_run else Path(args.rdashd)
        rdash_cli = tree / "build/src/dash-cli" if args.twin_dry_run else Path(args.rdash_cli)
        rdashd = rdashd.resolve() if args.twin_dry_run else without_mnxcheck(rdashd.resolve(), out)
        env = {**os.environ, "RDASHD": str(rdashd),
               "RDASH_CLI": str(rdash_cli.resolve()), "RDASHD_OBSERVER": "0",
               "RDASHD_NODES": "mn" if args.preset.startswith("modeb") else "alt",
               "RDASHD_STARTS": str(starts), "MIXNET_OUT": str(out),
               "RDASHD_ROLEPLAN": str(plan),
               "MIXNET_TWIN_DRY_RUN": "1" if args.twin_dry_run else "0",
               "MIXNET_WATCH": str(bins / "mixnet-watch"),
               "MIXNET_JUDGE": str(bins / "mixnet-judge"), "MIXNET_CONFORMANCE": str(bins / "dash-conformance"),
               "MIXNET_DIGEST": "1" if args.digest_dashd else "0", "TEST_RUNNER_PORT_MIN": str(G2_PORT_MIN),
               "PYTHONPATH": str(pylib(args.work)), "RDASHD_PROBE_DROP": "", "RDASHD_PROBE_SKIP": ""}
        env.pop("RDASHD_MN_CAPS", None)
        if args.twin_dry_run:
            env["MIXNET_GATE"] = "rehearsal"
        else:
            env.pop("MIXNET_GATE", None)
        if test_hooks is not None:
            print(f"mixed-b: rdashd test-hooks: {test_hooks}")
            (out / "seam-summary.txt").write_text(f"rdashd test-hooks: {test_hooks}\n")
        else:
            (out / "seam-summary.txt").unlink(missing_ok=True)
        env["DASHD"] = str(Path(args.digest_dashd).resolve() if args.digest_dashd else tree / "build/src/dashd")
        Path(args.tmpdirprefix).mkdir(mode=0o700, parents=True, exist_ok=True)
        log = out / "runner.log"
        exact = "|".join(map(re.escape, names))
        for name in names:
            for pattern in ("obs.jsonl", "nodes.json", "criteria.json", "watch.log", "seam-checks.jsonl", "PAGE-*.json",
                            NODE0_RESTART):
                for old in (out / name).glob(pattern):
                    old.unlink()
        tmpdir = tempfile.mkdtemp(prefix="mixed-b-", dir=args.tmpdirprefix)
        keep = args.keep_failed
        try:
            cmd = [sys.executable, str(tree / "src/test/functional/test_runner.py"), "--jobs=1",
                   f"--tmpdirprefix={tmpdir}", f"--filter=^(?:{exact})$", *selection(names)]
            with log.open("w") as f:
                rc = run_group(cmd, f, RUNNER_TERM_GRACE, env=env)
            results = parse_runner_output(log.read_text(errors="replace"))
            counts = count_starts(starts.read_text().splitlines(), names)
            passed = rc == 0
            entries = {}
            for name in names:
                entries[name] = mixed_b_entry(results.get(name), out / name, counts[name])
                criteria = out / name / "criteria.json"
                verdict = "missing criteria.json"
                if criteria.is_file():
                    try:
                        report = json.loads(criteria.read_text())["report"]
                        verdict = f"{report['gate']} passed={report['passed']}"
                        if report["gate"] == "rehearsal" and report["passed"] is False:
                            passed = False
                    except (ValueError, KeyError, TypeError):
                        verdict = "judge produced no verdict"
                        passed = False
                passed &= results.get(name) == "Passed" and criteria.is_file()
                if needs_rust and not counts[name]:
                    print(f"mixed-b: no rdashd start in {name}", file=sys.stderr)
                    passed = False
                if args.twin_dry_run:
                    binary_note = " (Core binaries, --twin-dry-run)"
                elif test_hooks is not None:
                    binary_note = f"; test-hooks: {test_hooks}"
                else:
                    binary_note = ""
                print(f"{name}: {results.get(name, 'missing result')}; {verdict}; rdashd starts: {counts[name]}{binary_note}")
                if mixed_b_class(entries[name]) == "criteria":
                    print(f"{name}: criteria: {render_criteria(entries[name])}")
                c4 = entries[name]["criteria"].get("C4", {}).get("status", "missing")
                if args.c4 and c4 not in MIXED_B_C4_JUDGED:
                    print(f"mixed-b: C4 not judged in {name}: {c4}", file=sys.stderr)
                    passed = False
            if passed:
                keep = False
            return mixed_b_outcome(args, passlist, compared, entries, passed, out, ran)
        finally:
            if keep:
                for seam_file in Path(tmpdir).rglob("seam/*.json"):
                    seam_file.unlink()
                print(f"mixed-b: keeping test datadirs in {tmpdir}", file=sys.stderr)
            else:
                shutil.rmtree(tmpdir)


def mixed_b_outcome(args, passlist, compared, entries, passed, out, ran):
    """Compare a finished run with the passlist, rewrite it on --update, publish the result last
    and give the exit status: 1 for a test failure or another difference, CRITERIA_EXIT when the
    only differences are criteria `fail`/`incomplete`, 0 otherwise."""
    criteria = sorted(n for n, e in entries.items() if mixed_b_class(e) == "criteria")
    diff = []
    if compared:
        committed = passlist["presets"][args.preset]
        if args.tests is not None:
            committed = {n: e for n, e in committed.items() if n in entries}
        diff = mixed_b_compare(committed, entries)
        for _, cls, line in diff:
            print(f"{MIXED_B}: {cls}: {line}")
        print(f"{MIXED_B}: {'DIFFERS from' if diff else 'same as'} {MIXED_B}.json")
    else:
        print(f"{MIXED_B}: not compared with {MIXED_B}.json (preset {args.preset}, caps {args.caps}"
              f"{', --twin-dry-run' if args.twin_dry_run else ''}{', --c4' if args.c4 else ''})")
    refused = sorted({n for n, e in entries.items() if mixed_b_class(e) != "pass"
                      or any(r["provenance"] != "rust" for r in e["criteria"].values())})
    if args.update and (refused or not passed):
        print(f"{MIXED_B}: --update refused: {', '.join(refused) or 'the run failed'}", file=sys.stderr)
    elif args.update:
        listed = {n: mixed_b_listed(e) for n, e in entries.items()}
        body = {"caps": passlist["caps"],
                "presets": {**passlist["presets"], args.preset: {**passlist["presets"][args.preset], **listed}}}
        publish(HERE / f"{MIXED_B}.json", json.dumps(body, indent=1, sort_keys=True) + "\n")
        print(f"{MIXED_B}: wrote {HERE / f'{MIXED_B}.json'}")
        diff = []
    classes = {n: mixed_b_class(e) for n, e in entries.items()}
    result = {"preset": args.preset, "caps": caps_key(args.caps), "compared": compared,
              "complete": args.tests is None, "rdashd": ran,
              "tests": entries, "classes": classes,
              "diff": [{"test": n, "class": c, "line": line} for n, c, line in diff]}
    path = out / (MIXED_B_C4_RESULT if args.c4 else MIXED_B_RESULT)
    publish(path, json.dumps(result, indent=1, sort_keys=True) + "\n")
    if not passed or (args.update and refused):
        return 1
    kinds = {c for _, c, _ in diff} if compared else {"criteria"} if criteria else set()
    if not kinds:
        return 0
    return CRITERIA_EXIT if kinds == {"criteria"} else 1


def selftest():
    import unittest
    sys.path.insert(0, str(HERE))
    suite = unittest.defaultTestLoader.loadTestsFromNames(["test_func_compat", "test_g2_at"])
    return 0 if unittest.TextTestRunner(verbosity=1).run(suite).wasSuccessful() else 1


def main(argv=None):
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = p.add_subparsers(dest="cmd", required=True)
    home = Path.home()
    common = argparse.ArgumentParser(add_help=False)
    common.add_argument("--core", default=home / "workspace/dash", help="Dash Core repository with the pin branches")
    common.add_argument("--work", default=Path(os.environ.get("TMPDIR", "/work/tmp")) / "func-compat",
                        help="where trees are exported")
    lists = argparse.ArgumentParser(add_help=False)
    lists.add_argument("--program", default=home / "workspace/node-program", help="BACKLOG.md and PLAN.md")
    lists.add_argument("--update", metavar="WORKTREE", help="write the grown lists into this Core worktree")
    b = sub.add_parser("build", parents=[common])
    b.add_argument("--pin", choices=PINS, required=True)
    b.add_argument("--wallet", action="store_true")
    node = argparse.ArgumentParser(add_help=False)
    node.add_argument("--pin", choices=PINS, required=True)
    node.add_argument("--rdashd", default=RDC / "target/debug/rdashd")
    node.add_argument("--rdash-cli", default=RDC / "target/debug/rdash-cli")
    node.add_argument("--tmpdirprefix", default=Path(os.environ.get("TMPDIR", "/work/tmp")) / "func-compat-runs",
                      help="root of the test datadirs")
    r = sub.add_parser("run", parents=[common, node, lists])
    r.add_argument("--phase", required=True)
    r.add_argument("--rust-nodes", help="override the phase's RDASHD_NODES mask")
    r.add_argument("--jobs", "-j", type=int, default=4)
    r.add_argument("--out", default=Path(os.environ.get("TMPDIR", "/work/tmp")) / "func-compat-out")
    r.add_argument("tests", nargs="*", help="runner names; default: the phase targets and both lists")
    sub.add_parser("netns", parents=[common, node])
    c = sub.add_parser("patch", parents=[common])
    c.add_argument("--pin", choices=PINS, required=True)
    c.add_argument("--branch", help="another Core branch than the pin's")
    c.add_argument("--check", action="store_true")
    k = sub.add_parser("ratchet", parents=[common, lists])
    k.add_argument("--matrix", required=True)
    k.add_argument("--rerun", action="append", default=[], metavar="MATRIX",
                   help="a later run of passlisted tests that failed in --matrix; repeat for each run")
    m = sub.add_parser("mixed-a", parents=[common, node])
    m.add_argument("--branch", default=MIXED_A_CORE_BRANCH, help="Core branch to export (default: %(default)s)")
    m.add_argument("--jobs", "-j", type=int, default=2)
    m.add_argument("--out", default=Path(os.environ.get("TMPDIR", "/work/tmp")) / "func-compat-out")
    m.add_argument("--update", action="store_true", help="rewrite the committed passlist instead of diffing")
    m.add_argument("--observer", action="store_true",
                   help=f"add an rdashd observer connected to node 0; passlist {MIXED_A_OBS}.json")
    m.add_argument("tests", nargs="*", help="runner names; default: every DashTestFramework test")
    g = sub.add_parser("g2", parents=[common, node])
    g.add_argument("--branch", default=G2_CORE_BRANCH, help="Core branch to export (default: %(default)s)")
    g.add_argument("--mn", type=int, default=G2_DEFAULT_MN, help="the masternode ordinal on rdashd for every test; the default keeps G2_STEM_MN's (default: %(default)s)")
    g.add_argument("--jobs", "-j", type=int, default=4)
    g.add_argument("--test-timeout", type=int, default=900, help="seconds per test (default: %(default)s)")
    g.add_argument("--probe-drop", metavar="OPT[,OPT]",
                   help="drop these options on the rdashd node (a probe: never compared or written)")
    g.add_argument("--probe-skip", metavar="RPC[,RPC]",
                   help="leave the rdashd node out of these unserved reads in the framework's waits (a probe;"
                        " names: rust_nodes.PROBE_SKIPS, e.g. spork, quorum.dkgstatus)")
    g.add_argument("--out", default=Path(os.environ.get("TMPDIR", "/work/tmp")) / "func-compat-out")
    g.add_argument("--update", action="store_true", help=f"rewrite {G2}.json unless the run regressed")
    g.add_argument("--lock-wait", type=int, default=G2_LOCK_WAIT, metavar="SECONDS",
                   help=f"wait this long for the g2 port lock (G2_PORT_LOCK, default {G2_PORT_LOCK}), then exit"
                        f" {G2_LOCK_TIMEOUT} (default: %(default)s)")
    g.add_argument("tests", nargs="*", help="runner names; default: the G2 tests' every variant")
    mb = sub.add_parser("mixed-b", parents=[common, node])
    mb.add_argument("--preset", type=mixed_b_preset, required=True, metavar="modebN|altN")
    mb.add_argument("--caps", default=MIXED_B_CAPS,
                    help="the Rust masternode caps (default: %(default)s); none is a rehearsal, never compared")
    mb.add_argument("--tests", help="comma-separated runner names")
    binaries = mb.add_mutually_exclusive_group()
    binaries.add_argument("--digest-dashd", type=Path)
    binaries.add_argument("--twin-dry-run", action="store_true", help="run the Rust slots with the pinned Dash Core binaries")
    mb.add_argument("--keep-failed", action="store_true", help="keep the test datadirs if the run fails")
    mb.add_argument("--c4", action="store_true",
                    help=f"run only {MIXED_B_C4_TEST!r} (C4's DKG cases, judged with --c4-cases); needs the dkg"
                         f" cap and a masternode of each impl; writes {MIXED_B_C4_RESULT}; never compared with {MIXED_B}.json")
    mb.add_argument("--out", default=Path(os.environ.get("TMPDIR", "/work/tmp")) / "func-compat-mixed-b")
    mb.add_argument("--update", action="store_true",
                    help=f"write the run's entries into {MIXED_B}.json; refused unless every test and criterion passes"
                         " or is vacuous/not-run, with Rust provenance")
    sa = sub.add_parser("stage-a", help=f"aggregate a {MIXED_B_RESULT} over {MIXED_B}.json's tests")
    sa.add_argument("--result", required=True, action="append", help="a preset's mixed-b-result.json; repeat per preset")
    sa.add_argument("--c4-result", action="append",
                    help=f"a `mixed-b --c4` run's {MIXED_B_C4_RESULT}, for C4; repeat per run, each must pass on the presets' rdashd")
    sa.add_argument("--write", required=True, help="the aggregate criteria.json to write")
    a = sub.add_parser("adaptations", parents=[common, node])
    a.add_argument("--wallet", action="store_true")
    sub.add_parser("selftest")
    args = p.parse_args(argv)
    if args.cmd == "build":
        print(build(args.core, args.work, args.pin, args.wallet))
        return 0
    if args.cmd == "run":
        return run(args)
    if args.cmd == "patch":
        return patch(args)
    if args.cmd == "netns":
        return netns(args)
    if args.cmd == "ratchet":
        return ratchet(args)
    if args.cmd == "mixed-a":
        return mixed_a(args)
    if args.cmd == "mixed-b":
        return mixed_b(args)
    if args.cmd == "stage-a":
        return stage_a_cmd(args)
    if args.cmd == "g2":
        return g2(args)
    if args.cmd == "adaptations":
        tree = build(args.core, args.work, args.pin, args.wallet)
        return 1 if check_adaptations(tree, args.rdashd, args.rdash_cli, args.tmpdirprefix)[2] else 0
    return selftest()


if __name__ == "__main__":
    sys.exit(main())
