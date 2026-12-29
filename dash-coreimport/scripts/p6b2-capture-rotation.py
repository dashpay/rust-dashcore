#!/usr/bin/env python3
"""Capture a DIP0024 rotation regtest chain: node0 of Dash Core's feature_llmq_rotation.py, stopped.

Usage: p6b2-capture-rotation.py --core <dash checkout> --tag v24.0.2 --dashd <bin/dashd>
                                --work <dir> --out rdashd/tests/data/p6b2-rotation

The functional test runs from `git archive <tag> test/` with a hand-written config.ini and a
venv holding dash_hash (as conformance/scripts/regtest-v24.sh). node0's block files (cut at
their last record), block index, chainstate, evodb, llmq and indexes are taken, without LevelDB
LOG files. node0's last start's arguments come from its debug.log. A copy is started once,
offline, with the consensus arguments, to record the tip and its chain tips in fixture.json.
--work and --out must not exist; PROVENANCE.md names them, the dashd and the checkout by
placeholder. The capture stops above 5 MB.
"""

import argparse
import base64
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import socket
import subprocess
import sys
import time
import urllib.request

LIMIT = 5 * 1024 * 1024
MAGIC = bytes.fromhex("fcc1b7dc")
TREES = ["blocks", "chainstate", "evodb", "llmq", "indexes"]
CONSENSUS = {
    "vbparams",
    "dip3params",
    "testactivationheight",
    "budgetparams",
    "minimumdifficultyblocks",
    "powtargetspacing",
    "highsubsidyblocks",
    "highsubsidyfactor",
    "llmqchainlocks",
    "llmqinstantsenddip0024",
    "llmqplatform",
    "llmqmnhf",
    "llmqtestparams",
    "llmqtestinstantsendparams",
    "llmqtestinstantsenddip0024",
    "llmqtestplatformparams",
    "llmqdevnetparams",
}
CORE_ONLY = {"persistmempool", "tinyblk"}
BOTH = {"txindex", "coinstatsindex", "addressindex", "spentindex", "timestampindex"}
OFFLINE = [
    "-connect=0", "-dnsseed=0", "-fixedseeds=0", "-discover=0", "-listenonion=0",
    "-upnp=0", "-natpmp=0", "-disablewallet", "-listen=0", "-printtoconsole=0",
]
CONFIG = """[environment]
PACKAGE_NAME=Dash Core
PACKAGE_BUGREPORT=https://github.com/dashpay/dash/issues
SRCDIR={src}
BUILDDIR={src}
EXEEXT=
RPCAUTH={src}/share/rpcauth/rpcauth.py
[components]
ENABLE_WALLET=true
USE_SQLITE=true
USE_BDB=true
ENABLE_CLI=true
ENABLE_BITCOIND=true
ENABLE_ZMQ=true
"""


def sha256(path):
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


def records_end(data, undo):
    at = end = 0
    while at + 8 <= len(data) and data[at:at + 4] == MAGIC:
        size = int.from_bytes(data[at + 4:at + 8], "little")
        nxt = at + 8 + size + (32 if undo else 0)
        if nxt > len(data):
            break
        at = end = nxt
    return end


def last_start_args(log):
    """node0's arguments at its last start: (command line, config file), as `-name=value`."""
    text = Path(log).read_text(errors="replace")
    start = text.rfind("Dash Core version")
    assert start >= 0, "a start in node0's debug.log"
    argv, conf = [], []
    for line in text[start:].splitlines():
        m = re.search(r"(Command-line arg|Config file arg): (?:\[(\w+)\] )?([\w.-]+)=(.*)$", line)
        if not m:
            continue
        kind, section, name, raw = m.groups()
        value = json.loads(raw) if raw != "****" else raw
        if value is True:
            value = "1"
        elif value is False:
            value = "0"
        arg = f"-{name}={value}"
        (argv if kind == "Command-line arg" else conf).append(
            arg if section is None else f"[{section}] {arg}")
    return argv, conf


def unclassified(args):
    """The names in `args` that look like a consensus argument but are in no list."""
    known = CONSENSUS | CORE_ONLY | BOTH
    names = {arg.split("] ", 1)[-1].lstrip("-").split("=", 1)[0] for arg in args}
    return sorted(n for n in names - known
                  if n.startswith("llmq") or n.endswith("params")
                  or n in ("testactivationheight", "vbparams"))


def pick(args, names):
    out = []
    for arg in args:
        arg = arg.split("] ", 1)[-1]
        if arg.lstrip("-").split("=", 1)[0] in names and arg not in out:
            out.append(arg)
    return out


def free_port():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def rpc(port, datadir, method, params=()):
    cookie = (Path(datadir) / "regtest/.cookie").read_text()
    req = urllib.request.Request(
        f"http://127.0.0.1:{port}/",
        data=json.dumps({"id": 0, "method": method, "params": list(params)}).encode(),
        headers={"Authorization": "Basic " + base64.b64encode(cookie.encode()).decode()},
    )
    with urllib.request.urlopen(req, timeout=120) as reply:
        body = json.load(reply)
    assert body["error"] is None, body
    return body["result"]


def tip_of(dashd, datadir, args, tag):
    port = free_port()
    proc = subprocess.Popen([dashd, f"-datadir={datadir}", "-regtest", f"-rpcport={port}", *OFFLINE,
                             *args], stdin=subprocess.DEVNULL)
    try:
        for _ in range(600):
            try:
                best = rpc(port, datadir, "getbestblockhash")
                height = rpc(port, datadir, "getblockcount")
                tips = rpc(port, datadir, "getchaintips")
                break
            except (OSError, AssertionError):
                assert proc.poll() is None, "the copy's dashd exited"
                time.sleep(0.5)
        else:
            raise SystemExit("the copy's dashd did not answer")
        network = rpc(port, datadir, "getnetworkinfo")
        rpc(port, datadir, "stop")
        assert proc.wait(timeout=120) == 0
    finally:
        if proc.poll() is None:
            proc.kill()
            proc.wait()
    version, subversion = network.get("version"), network.get("subversion")
    if type(version) is not int or version < 0:
        raise SystemExit(f"invalid getnetworkinfo version: {version!r}")
    release = f"{version // 10000}.{version // 100 % 100}.{version % 100}"
    if tag != f"v{release}" or subversion != f"/Dash Core:{release}/":
        raise SystemExit(f"getnetworkinfo version {version}, subversion {subversion!r} do not match {tag}")
    return best, height, tips, version, subversion


def main():
    p = argparse.ArgumentParser()
    p.add_argument("--core", required=True)
    p.add_argument("--tag", default="v24.0.2")
    p.add_argument("--dashd", required=True)
    p.add_argument("--work", required=True)
    p.add_argument("--out", required=True)
    p.add_argument("--portseed", type=int, default=4242)
    a = p.parse_args()
    os.umask(0o077)
    work, out, dashd = Path(a.work).resolve(), Path(a.out).resolve(), Path(a.dashd).resolve()
    if out.exists():
        raise SystemExit(f"{out} exists")
    work.mkdir(parents=True)
    os.chmod(work, 0o700)
    commit = subprocess.check_output(["git", "-C", a.core, "rev-parse", f"{a.tag}^{{commit}}"],
                                     text=True).strip()
    src = work / "core"
    src.mkdir()
    archive = subprocess.Popen(["git", "-C", a.core, "archive", a.tag, "test/"], stdout=subprocess.PIPE)
    subprocess.check_call(["tar", "-x", "-C", str(src)], stdin=archive.stdout)
    assert archive.wait() == 0
    (src / "test/config.ini").write_text(CONFIG.format(src=src))
    venv = work / "venv"
    if not (venv / "bin/python").exists():
        subprocess.check_call([sys.executable, "-m", "venv", str(venv)])
        subprocess.check_call([str(venv / "bin/pip"), "-q", "install", "dash_hash"])
    ft = work / "ft"
    test_argv = ["feature_llmq_rotation.py", f"--configfile={src}/test/config.ini", "--nocleanup",
                 f"--tmpdir={ft}", "--timeout-factor=4", f"--portseed={a.portseed}"]
    env = dict(os.environ, DASHD=str(dashd), DASHCLI=str(dashd.parent / "dash-cli"))
    subprocess.check_call([str(venv / "bin/python"), *test_argv], cwd=src / "test/functional", env=env)

    node0 = ft / "node0"
    argv, conf = last_start_args(node0 / "regtest/debug.log")
    if unclassified(conf + argv):
        raise SystemExit(f"unclassified arguments: {unclassified(conf + argv)}")
    mocktime = [x.split("=", 1)[1] for x in argv if x.startswith("-mocktime=")]
    consensus = pick(conf + argv, CONSENSUS)
    core_only = pick(conf + argv, CORE_ONLY)
    both = pick(conf + argv, BOTH)

    taken = out / "regtest"
    for tree in TREES:
        if (node0 / "regtest" / tree).is_dir():
            shutil.copytree(node0 / "regtest" / tree, taken / tree,
                            ignore=shutil.ignore_patterns("LOG", "LOG.old"))
    for path in sorted((taken / "blocks").glob("*.dat")):
        name = path.name
        if name.startswith(("blk", "rev")):
            data = path.read_bytes()
            end = records_end(data, name.startswith("rev"))
            if any(data[end:]):
                raise SystemExit(f"{name}: non-zero bytes past its last record at {end}")
            path.write_bytes(data[:end])

    check = work / "check"
    shutil.copytree(taken, check / "regtest")
    best, height, tips, version, subversion = tip_of(str(dashd), check, consensus + core_only + both, a.tag)
    branches = sorted((t["height"], t["hash"], t["status"]) for t in tips if t["status"] != "active")

    (out / "fixture.json").write_text(json.dumps({
        "tip": best, "height": height, "consensus": consensus, "core_only": core_only, "both": both,
        "branches": [{"height": h, "hash": x, "status": st} for h, x, st in branches],
    }, indent=2) + "\n")
    lines = [
        "# p6b2-rotation",
        "",
        f"- tag: {a.tag} ({commit})",
        f"- dashd: sha256 {sha256(dashd)}, version {version}, subversion {subversion}",
        f"- script: dash-coreimport/scripts/p6b2-capture-rotation.py {' '.join(sys.argv[1:])}",
        f"- test argv: {' '.join(test_argv)}",
        f"- node0 command line: {' '.join(argv)}",
        f"- node0 conf: {'; '.join(conf)}",
        f"- mocktime: {mocktime[-1] if mocktime else 'none'}",
        f"- taken: node0/regtest/{{{','.join(t for t in TREES if (taken / t).is_dir())}}}, "
        "blk and rev files cut at their last record, LevelDB LOG files left out",
        f"- tip: {best} at height {height}",
        *[f"- branch: {x} at height {h}, {st}" for h, x, st in branches],
        "",
    ]
    text = "\n".join(lines)
    for path, name in [(work, "<work>"), (out, "<out>"), (dashd, "<dashd>"),
                       (Path(a.core).resolve(), "<core>")]:
        text = text.replace(str(path), name)
    (out / "PROVENANCE.md").write_text(text)
    files = sorted(p for p in out.rglob("*") if p.is_file())
    (out / "SHA256SUMS.json").write_text(json.dumps(
        {str(p.relative_to(out)): sha256(p) for p in files}, indent=2, sort_keys=True) + "\n")
    size = sum(p.stat().st_size for p in out.rglob("*") if p.is_file())
    print(f"{out}: {size} bytes")
    if size > LIMIT:
        raise SystemExit(f"stop: {size} bytes is above {LIMIT}")
    ignored = subprocess.run(["git", "check-ignore", "--stdin"], cwd=out, text=True,
                             input="\n".join(str(p) for p in files) + "\n",
                             capture_output=True).stdout.split()
    if ignored:
        print("an ignore rule matches these; add them with git add -f:", *ignored, sep="\n  ")


if __name__ == "__main__":
    main()
