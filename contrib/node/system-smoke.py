#!/usr/bin/env python3
"""rdashd beside Dash Core's own release on this system: written for Windows, and runs on Linux too.

Both sync the same regtest chain and are stopped, restarted and killed, and what they say and do is
compared. rdash-wallet makes a wallet from one of Dash Core's, which rdashd then loads.

usage: contrib/node/system-smoke.py --ours DIR --core DIR_OR_ZIP [--default-datadir]
  --ours             the directory with rdashd, rdash-cli and rdash-wallet
  --core             the directory with dashd, or dashcore-24.0.7-win64.zip, which is checked first
  --default-datadir  also start both without -datadir. They make directories in the user's own
                     application data, so this is for a machine that is thrown away.
"""

import argparse
import base64
import hashlib
import http.client
import json
import os
import re
import signal
import socket
import subprocess
import sys
import tempfile
import time
import zipfile
from pathlib import Path

WINDOWS = os.name == "nt"
EXE = ".exe" if WINDOWS else ""
# From the release's SHA256SUMS.asc, signed by 15191D05B5CF956FE37C95962176C4A5D01EA524.
CORE_ZIP_SHA256 = "2f2cb181b7b7f4d9eb2c27c7d9c93183958434cf88ed4902bd363fde45ea617c"
FIXTURES = Path(__file__).resolve().parents[2] / "dash-coreimport/tests/data/wallet"
TIMEOUT = 120


class RpcError(Exception):
    pass


def free_port():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def wait(what, done):
    end = time.monotonic() + TIMEOUT
    while time.monotonic() < end:
        if done():
            return
        time.sleep(0.2)
    raise AssertionError(f"timed out: {what}")


class Node:
    def __init__(self, binary, datadir, *extra):
        self.binary = Path(binary)
        self.name = self.binary.stem
        self.datadir = Path(datadir)
        self.datadir.mkdir(exist_ok=True)
        self.extra = extra
        self.port, self.rpc_port = free_port(), free_port()
        self.process = self.output = None

    def args(self):
        return [
            str(self.binary), "-regtest", f"-datadir={self.datadir}", f"-rpcport={self.rpc_port}",
            f"-bind=127.0.0.1:{self.port}", "-dnsseed=0", "-fixedseeds=0",
            "-printtoconsole=0", *self.extra,
        ]  # fmt: skip

    def start(self):
        # A console event reaches a whole process group, which is not to be this script's.
        group = {"creationflags": subprocess.CREATE_NEW_PROCESS_GROUP} if WINDOWS else {}
        self.output = tempfile.TemporaryFile()
        self.process = subprocess.Popen(
            self.args(), stdin=subprocess.DEVNULL, stdout=self.output, stderr=self.output, **group
        )
        wait(f"RPC of {self.name}", self.answers)
        return self

    def said(self):
        self.output.seek(0)
        return self.output.read().decode(errors="replace")

    def answers(self):
        code = self.process.poll()
        assert code is None, f"{self.name} ended with {code}: {self.said()}"
        try:
            self("getblockcount")
            return True
        except (OSError, RpcError, http.client.HTTPException):
            return False

    def __call__(self, method, *params, wallet=None):
        cookie = (self.datadir / "regtest/.cookie").read_bytes()
        connection = http.client.HTTPConnection("127.0.0.1", self.rpc_port, timeout=TIMEOUT)
        headers = {"Authorization": "Basic " + base64.b64encode(cookie).decode()}
        body = json.dumps({"id": 0, "method": method, "params": params})
        connection.request("POST", f"/wallet/{wallet}" if wallet else "/", body, headers)
        response = connection.getresponse()
        answer = response.read()
        connection.close()
        # A killed node leaves its cookie, which the next one replaces while it starts.
        if response.status == http.client.UNAUTHORIZED:
            raise RpcError("the cookie is refused")
        try:
            answer = json.loads(answer)
        except ValueError:
            raise AssertionError(f"{self.name} answers {response.status}: {answer!r}") from None
        if answer["error"]:
            raise RpcError(answer["error"])
        return answer["result"]

    def ended(self):
        """The exit code, once it is there."""
        code = self.process.wait(TIMEOUT)
        said = self.said()
        assert said == "", f"{self.name} said: {said}"
        return code

    def stop(self):
        self("stop")
        return self.ended()

    def interrupt(self):
        """What Ctrl-Break does at a console, and Ctrl-C elsewhere."""
        self.process.send_signal(signal.CTRL_BREAK_EVENT if WINDOWS else signal.SIGINT)
        return self.ended()

    def kill(self):
        self.process.kill()
        self.process.wait(TIMEOUT)

    def log(self):
        log = self.datadir / "regtest/debug.log"
        return log.read_text(encoding="utf-8", errors="replace") if log.exists() else ""


def check(what, ours, core):
    assert ours == core, f"{what}\n  rdashd: {ours!r}\n  dashd:  {core!r}"
    print(f"ok: {what}: {ours!r}"[:300], flush=True)


def core_dir(path, scratch):
    if path.is_dir():
        return path
    found = hashlib.sha256(path.read_bytes()).hexdigest()
    assert found == CORE_ZIP_SHA256, f"{path} has the SHA-256 {found}"
    with zipfile.ZipFile(path) as archive:
        archive.extractall(scratch / "core")
    return next((scratch / "core").glob("*/bin"))


def plain(node, text):
    """`text` without what must differ: the program, its product and its directory."""
    text = text.replace(str(node.datadir), "DATADIR").replace("\r\n", "\n")
    return re.sub(r"rdashd|Dash Core", "PROGRAM", text)


def second_start(node):
    """What a start on a data directory in use says, and its exit code."""
    done = subprocess.run(node.args(), stdin=subprocess.DEVNULL, capture_output=True, timeout=TIMEOUT)
    return done.returncode, plain(node, (done.stdout + done.stderr).decode())


def default_datadir(binary):
    """Where a start without -datadir makes its files."""
    roots = [Path(os.environ["APPDATA"])] if WINDOWS else [Path.home()]
    before = {path for root in roots for path in root.iterdir()}
    port = free_port()
    process = subprocess.Popen(
        [str(binary), "-regtest", "-listen=0", "-connect=0", f"-rpcport={port}"],
        stdin=subprocess.DEVNULL,
    )
    try:
        wait(
            f"the default data directory of {binary.stem}",
            lambda: any((p / "regtest/debug.log").exists() for root in roots for p in root.iterdir()
                        if p not in before),
        )  # fmt: skip
        made = {path for root in roots for path in root.iterdir()} - before
    finally:
        process.kill()
        process.wait(TIMEOUT)
    [made] = made
    return made


def files(node):
    """The names in the data directory, but for the databases that only one of the two has."""
    names = {path.name for path in (node.datadir / "regtest").iterdir()}
    return sorted(names - {"divergence", "evodb"})


def tip(node):
    return node("getblockcount"), node("getbestblockhash")


def coins(node):
    found = node("gettxoutsetinfo")
    return {key: found[key] for key in ("height", "bestblock", "txouts", "hash_serialized_2")}


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--ours", type=Path, required=True)
    parser.add_argument("--core", type=Path, required=True)
    parser.add_argument("--default-datadir", action="store_true")
    options = parser.parse_args()
    ours = options.ours.resolve()
    nodes = []
    with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as scratch:
        # As the system names it: a runner's TEMP can have a short name in it.
        scratch = Path(scratch).resolve()
        dashd = core_dir(options.core.resolve(), scratch) / f"dashd{EXE}"
        failed = True
        try:
            run(options, scratch, ours, dashd, nodes)
            failed = False
        finally:
            for node in nodes:
                if not node.process:
                    continue
                if node.process.poll() is None:
                    node.kill()
                if failed:
                    print(f"--- {node.name}\n{node.said()}\n{node.log()[-6000:]}", flush=True)
    print("system smoke: every check passed")


def run(options, scratch, ours, dashd, nodes):
    # Core's Windows release cannot mine.
    miner = Node(ours / f"rdashd{EXE}", scratch / "miner", "-connect=0")
    peer = f"-connect=127.0.0.1:{miner.port}"
    core = Node(dashd, scratch / "core data \u00e9", peer)
    node = Node(ours / f"rdashd{EXE}", scratch / "our data \u00e9", peer)
    nodes += [miner, core, node]
    both = (node, core)
    miner.start()
    address = miner("decodescript", "51")["p2sh"]
    miner("generatetoaddress", 120, address)

    for each in both:
        each.start()
    for each in both:
        wait(f"{each.name} syncs", lambda: tip(each) == tip(miner))
    check("the tip", tip(node), tip(core))
    check("the coins", coins(node), coins(core))
    check("a second start", second_start(node), second_start(core))
    names = "localservicesnames"
    check("services", node("getnetworkinfo")[names], core("getnetworkinfo")[names])
    check("files", *(files(each) for each in both))

    check("the RPC stop", *(each.stop() for each in both))
    miner("generatetoaddress", 5, address)
    for each in both:
        each.start()
        wait(f"{each.name} syncs", lambda: tip(each) == tip(miner))
    check("the stop at the console", *(each.interrupt() for each in both))
    for each in both:
        ends = each.log().count("Shutdown: done")
        assert ends == 2, f"{each.name} was cut short: {ends} of its two stops are in the log"

    for each in both:
        each.start()
    # Killed with blocks on their way.
    miner("generatetoaddress", 300, address)
    for each in both:
        wait(f"{each.name} is at work", lambda: tip(each)[0] > 125)
        each.kill()
    for each in both:
        each.start()
        wait(f"{each.name} syncs", lambda: tip(each) == tip(miner))
    check("the coins after a kill", coins(node), coins(core))
    check("verifychain", node("verifychain", 4, 0), core("verifychain", 4, 0))

    wallet(ours, node)
    wallet_files(node, scratch)
    for each in (node, core, miner):
        assert each.stop() == 0
    if options.default_datadir:
        made = [default_datadir(each.binary) for each in both]
        check("where the default data directories are", made[0].parent, made[1].parent)
        # Never the same one (DEC-201 Q5).
        names = ["RDashCore", "DashCore"] if WINDOWS else [".rdashcore", ".dashcore"]
        found = [path.name for path in made]
        assert found == names, found
        print(f"ok: the default data directories: {found}")


def wallet(ours, node):
    """A wallet of Dash Core's, encrypted, whose passphrase comes through a pipe."""
    truth = json.loads((FIXTURES / "bdb-encrypted.json").read_bytes())
    passphrase = truth["wallet_passphrase"]
    node.stop()
    command = [
        str(ours / f"rdash-wallet{EXE}"), "-regtest", f"-datadir={node.datadir}", "-wallet=imported",
        "import-core", str(FIXTURES / "bdb-encrypted.dat"),
    ]  # fmt: skip
    done = subprocess.run(command, input=(passphrase + "\n").encode(), capture_output=True, timeout=TIMEOUT)
    assert done.returncode == 0, done
    node.start()
    node("loadwallet", "imported")
    try:
        node("walletpassphrase", "not it", 60)
        raise AssertionError("a wrong passphrase unlocks the wallet")
    except RpcError:
        pass
    node("walletpassphrase", passphrase, 60)
    address = node("getnewaddress")
    info = node("getaddressinfo", address)
    assert info["ismine"], info
    print(f"ok: the imported wallet unlocks and gives {address}")


def wallet_files(node, scratch):
    """What a wallet does to files that are there and open."""
    node("createwallet", "own")
    address = node("getnewaddress", wallet="own")
    copy = scratch / "own \u00e9.bak"
    for _ in range(2):
        node("backupwallet", str(copy), wallet="own")
    node("encryptwallet", "a passphrase", wallet="own")
    node("backupwallet", str(copy), wallet="own")
    node("unloadwallet", "own")
    node("loadwallet", "own")
    node("restorewallet", "restored", str(copy))
    for name in ("own", "restored"):
        node("walletpassphrase", "a passphrase", 60, wallet=name)
        assert node("getaddressinfo", address, wallet=name)["ismine"], name
    left = sorted(path.name for path in (node.datadir / "regtest/wallets/own").iterdir())
    assert [name for name in left if "rdashd" in name] == ["wallet.dat.rdashd-lock"], left
    print(f"ok: a wallet's backup, encryption and restore leave {left}")


if __name__ == "__main__":
    main()
