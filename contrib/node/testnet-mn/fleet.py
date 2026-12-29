#!/usr/bin/env python3
"""fleet.py: several masternodes on one machine, each with a systemd unit, a data directory and a port of its own. Runs as root.

fleet.py FLEET.toml install ARCHIVE [--dashd BIN_DIR]   the binaries, users, units and settings; run it again after a change of FLEET.toml
fleet.py FLEET.toml key NAME                            the operator key from stdin into NAME's settings; no output shows it
fleet.py FLEET.toml check [NAME...]                     is each one ready, to be registered or to serve? 0 yes, 1 no
fleet.py FLEET.toml swap-settings NAME                  prints the settings hotswap.py needs for a drill masternode
fleet.py FLEET.toml sample                              one JSON object with what soak.py records of each masternode

For masternode mn1: unit rdashd@mn1, settings /etc/rdashd-mn1/serve.conf, data /var/lib/rdashd-mn1. A drill masternode has the same
with dashd-mn1. The two units of one masternode can't run together: systemd stops the one before it starts the other.
"""
import argparse, json, os, pwd, re, shutil, socket, subprocess, sys, tarfile, tempfile, time, tomllib
from hashlib import sha256
from pathlib import Path

HERE = Path(__file__).resolve().parent
RECORD = Path("/var/lib/mn-fleet")
KEY = re.compile(r"(?m)^masternodeblsprivkey=.*\n")
CLSIG = b"\x05clsig"
RPC, SYNC_RPC = 10000, 10100  # added to the P2P port


def run(*command, **options):
    return subprocess.run([str(c) for c in command], check=True, text=True, **options)


def answer(command, timeout=60, text=None):
    """The command's JSON or text; None if it fails."""
    try:
        done = subprocess.run([str(c) for c in command], capture_output=True, text=True, timeout=timeout, input=text,
                              stdin=None if text else subprocess.DEVNULL)
    except (OSError, subprocess.TimeoutExpired):
        return None
    if done.returncode:
        return None
    try:
        return json.loads(done.stdout)
    except ValueError:
        return done.stdout.strip()


class Masternode:
    def __init__(self, fleet, entry):
        self.fleet, self.name, self.port = fleet, entry["name"], entry.get("port")
        self.pro_tx_hash, self.drill, self.evonode = entry.get("pro_tx_hash", ""), entry.get("drill", False), entry.get("evonode", False)
        self.external, self.entry = "cli" in entry, entry
        if not re.fullmatch("[a-z0-9]+", self.name):
            sys.exit(f"{self.name}: a name has small letters and digits only")

    def programs(self):
        return ("rdashd", "dashd") if self.drill else ("rdashd",)

    def unit(self, program):
        return f"{program}@{self.name}"

    def etc(self, program):
        return Path(f"/etc/{program}-{self.name}")

    def data(self, program):
        return Path(f"/var/lib/{program}-{self.name}")

    def netdir(self, program):
        chain, _, name = self.fleet["network"].partition("=")
        return self.data(program) / {"testnet": "testnet3", "regtest": "regtest"}.get(chain, f"devnet-{name}")

    def serving(self):
        """The program whose unit is up, or None. A unit that is starting counts."""
        for program in self.programs():
            if show(self.unit(program), "ActiveState") in ("active", "activating", "deactivating", "reloading"):
                return program
        return None

    def cli(self, program, mode="serve"):
        if self.external:
            return self.entry["cli"]
        client = "rdash-cli" if program == "rdashd" else "dash-cli"
        return [f"/usr/bin/{client}", f"-conf={self.etc(program)}/{mode}.conf", f"-datadir={self.data(program)}"]

    def log(self, program):
        return Path(self.entry["log"]) if self.external else self.netdir(program) / "debug.log"

    def settings(self, mode, key):
        chain, _, _ = self.fleet["network"].partition("=")
        section = {"testnet": "test"}.get(chain, chain)
        lines = [f"{chain}=1" if self.fleet["network"] == chain else self.fleet["network"], "txindex=1", "peerblockfilters=1", "blockfilterindex=1",
                 "listenonion=0", "printtoconsole=0", "debug=llmq", "debug=llmq-dkg", "debug=llmq-sigs", "debug=coinjoin"]
        if self.fleet.get("pushversion"):
            lines.append(f"pushversion={self.fleet['pushversion']}")
        lines += self.fleet.get("options", [])
        if mode == "serve":
            lines += [key] if key else []
            lines += [f"[{section}]", f"port={self.port}", f"externalip={self.fleet['address']}", f"rpcport={self.port + RPC}"]
        else:
            lines += [f"[{section}]", "listen=0", f"rpcport={self.port + SYNC_RPC}"]
        return "\n".join(lines + self.fleet.get("section_options", [])) + "\n"


def show(unit, *properties):
    values = answer(["systemctl", "show", unit, *(f"--property={p}" for p in properties)]) or ""
    found = dict(line.partition("=")[::2] for line in str(values).splitlines())
    return found.get(properties[0], "") if len(properties) == 1 else found


def write(path, text, owner, mode=0o600):
    """In one step, and never readable by others in between."""
    tmp = path.with_name(path.name + ".tmp")
    tmp.unlink(missing_ok=True)
    with open(os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL, mode), "w") as f:
        f.write(text)
    shutil.chown(tmp, owner, owner)
    tmp.replace(path)


def template(shipped, program):
    """The release's rdashd.service, as rdashd@.service or dashd@.service."""
    other = "dashd" if program == "rdashd" else "rdashd"
    text = re.sub(r"/(run|etc|var/lib)/rdashd\b", r"/\1/rdashd-%i", shipped)
    text = re.sub(r"(?m)^(Runtime|Configuration|State)Directory=rdashd$", r"\1Directory=rdashd-%i", text)
    text = text.replace("/dash.conf", "/serve.conf").replace("TimeoutStopSec=600", "TimeoutStopSec=30min")
    text = "".join(line + "\n" for line in text.splitlines() if not line.startswith("#"))
    if program == "dashd":
        text = text.replace("rdashd", "dashd")
    for line in f"-conf=/etc/{program}-%i/serve.conf", f"-datadir=/var/lib/{program}-%i", f"StateDirectory={program}-%i", "TimeoutStopSec=30min":
        if line not in text:
            sys.exit(f"the release's rdashd.service has changed: no {line}")
    return text.replace("[Unit]\n", f"[Unit]\nConflicts={other}@%i.service\nAfter={other}@%i.service\n", 1)


def install(nodes, archive, dashd):
    archive = Path(archive).resolve()
    sums = dict(reversed(line.split()) for line in (archive.parent / "SHA256SUMS").read_text().splitlines())
    if sums.get(archive.name) != sha256(archive.read_bytes()).hexdigest():
        sys.exit(f"{archive.name} isn't the file that SHA256SUMS beside it names")
    if any(n.drill for n in nodes) and not (dashd or Path("/usr/bin/dashd").exists()):
        sys.exit("a drill masternode needs --dashd with Dash Core's bin directory")
    with tempfile.TemporaryDirectory(dir="/var/tmp") as tmp:
        with tarfile.open(archive) as tar:
            tar.extractall(tmp, filter="data")
        top, = Path(tmp).iterdir()
        for name in "rdashd", "rdash-cli":
            run("install", "-m", "0755", top / "bin" / name, "/usr/bin/")
        shipped = (top / "share/rdashd.service").read_text()
    if dashd:
        for name in "dashd", "dash-cli":
            run("install", "-m", "0755", Path(dashd) / name, "/usr/bin/")
    for program in {p for n in nodes for p in n.programs()}:
        try:
            pwd.getpwnam(program)
        except KeyError:
            run("useradd", "--system", "--user-group", "--home-dir", "/nonexistent", "--shell", "/usr/sbin/nologin", program)
        Path(f"/etc/systemd/system/{program}@.service").write_text(template(shipped, program))
    logs = []
    for node in nodes:
        for program in node.programs():
            configure(node, program)
            logs.append(f"{node.log(program)} {{\n  su {program} {program}\n  daily\n  rotate 40\n  compress\n  delaycompress\n  missingok\n  nocreate\n"
                        f"  postrotate\n    systemctl reload --no-block {node.unit(program)} >/dev/null 2>&1 || true\n  endscript\n}}\n")
    Path("/etc/logrotate.d/mn-fleet").write_text("".join(logs))
    RECORD.mkdir(mode=0o700, exist_ok=True)
    run("systemctl", "daemon-reload")
    print("installed: " + ", ".join(n.unit(p) for n in nodes for p in n.programs()))
    print("a running node takes new settings at its next restart; a new one starts with: systemctl enable --now rdashd@NAME")


def configure(node, program, key=None):
    """Its settings from FLEET.toml. The operator key stays the one that is there, unless a new one is given."""
    for d, mode in (node.etc(program), 0o710), (node.data(program), 0o710):
        d.mkdir(mode=mode, exist_ok=True)
        shutil.chown(d, program, program)
    serve = node.etc(program) / "serve.conf"
    if key is None and serve.exists() and (old := KEY.search(serve.read_text())):
        key = old[0].strip()
    write(serve, node.settings("serve", key), program)
    write(node.etc(program) / "sync.conf", node.settings("sync", None), program)


def set_key(node):
    secret = sys.stdin.readline().strip()
    if not re.fullmatch("[0-9a-f]{64}", secret):
        sys.exit("stdin has no operator key (64 hex digits in one line)")
    program = node.serving() or "rdashd"
    public = answer([*node.cli(program), "-stdin", "bls", "fromsecret"], text=secret + "\n")
    if not isinstance(public, dict):
        sys.exit(f"{node.unit(program)} must run and answer first, and the key must be a valid one")
    for each in node.programs():
        configure(node, each, f"masternodeblsprivkey={secret}")
    print(f"{node.name}: operator public key {public['public']}. Now: systemctl restart {node.unit(program)}")


def has_key(node, program):
    return bool(KEY.search((node.etc(program) / "serve.conf").read_text()))


def check(fleet, node):
    """Each line: what, and whether it is so. The last word says for what the node is ready."""
    good = True

    def point(what, ok, detail=""):
        nonlocal good
        good &= bool(ok)
        print(f"  {'ok  ' if ok else 'FAIL'} {what}{f' ({detail})' if detail != '' else ''}")

    program = "rdashd" if node.external else node.serving()
    print(f"{node.name}: {program or 'nothing runs'}")
    if program is None:
        print(f"  FAIL no unit is up: systemctl enable --now {node.unit('rdashd')}")
        return False
    key = True
    if not node.external:
        up = show(node.unit(program), "ActiveState")
        point("the unit is up", up == "active", up)
        enabled = [p for p in node.programs() if answer(["systemctl", "is-enabled", node.unit(p)]) == "enabled"]
        point("this unit starts with the machine, and no other of this masternode", enabled == [program], ", ".join(enabled) or "none is enabled")
        serve = node.etc(program) / "serve.conf"
        point("only the service's user reads its settings", serve.stat().st_mode & 0o077 == 0 and serve.owner() == program)
        key = has_key(node, program)
        point("40 GB of disk are free" if fleet["network"] == "testnet" else "the disk isn't full",
              shutil.disk_usage(node.data(program)).free > (40e9 if fleet["network"] == "testnet" else 1e9), f"{shutil.disk_usage(node.data(program)).free / 1e9:.0f} GB")
    if shutil.which("timedatectl") and fleet["network"] == "testnet":
        point("the clock is synchronized", answer(["timedatectl", "show", "--property=NTPSynchronized", "--value"]) == "yes")
    ask = lambda *words: answer([*node.cli(program), *words])
    chain, net, sync = ask("getblockchaininfo"), ask("getnetworkinfo"), ask("mnsync", "status")
    if not all(isinstance(x, dict) for x in (chain, net, sync)):
        point("the node answers", False)
        return False
    point("the chain is synced", not chain["initialblockdownload"] and chain["blocks"] == chain["headers"] and time.time() - chain["mediantime"] < 7200,
          f"{chain['blocks']} of {chain['headers']}")
    point("mnsync is done", sync["IsSynced"], sync["AssetName"])
    point("the transaction index is synced", (ask("getindexinfo") or {}).get("txindex", {}).get("synced"))
    point("it relays transactions", net["localrelay"])
    point("no warning", not chain["warnings"], chain["warnings"])
    peers = net["connections"]
    point("8 peers or more" if fleet["network"] == "testnet" else "it has peers", peers >= (8 if fleet["network"] == "testnet" else 1), peers)
    if not node.external:
        try:
            socket.create_connection((fleet["address"], node.port), 10).close()
            point(f"port {node.port} answers from here", True)
        except OSError as e:
            point(f"port {node.port} answers from here", False, e)
    if not key:
        print(f"  no operator key yet: fleet.py key {node.name}" if good else "  not ready")
        return good
    point("it has the DKG runtime", "session" in (ask("quorum", "dkgstatus") or {}))
    status = ask("masternode", "status") or {}
    if not node.pro_tx_hash:
        point("it waits for its registration", status.get("state") == "WAITING_FOR_PROTX", status.get("state"))
        print("  ready to be registered; look at its port from outside too: soak.py reach" if good else "  NOT ready to be registered")
        return good
    point("it is the READY masternode of this registration", status.get("state") == "READY" and status.get("proTxHash") == node.pro_tx_hash, status.get("state"))
    state = (ask("protx", "info", node.pro_tx_hash) or {}).get("state", {})
    point("PoSe score 0 and no ban", state.get("PoSePenalty") == 0 and state.get("PoSeBanHeight") == -1, f"{state.get('PoSePenalty')}, {state.get('PoSeBanHeight')}")
    print("  READY" if good else "  NOT ready")
    return good


LINE = re.compile(rb"-- (created sigShare|recovered signature|recover single-node signature)\. (?:signHash=\w+, )?id=(\w+)")


def read_log(node, program, tip):
    """What the log says since the last sample. Its state: how far it was read, and the totals."""
    path, memory = node.log(program), RECORD / f"{node.name}-{program}.json"
    try:
        state = json.loads(memory.read_text())
    except (OSError, ValueError):
        state = {"inode": 0, "offset": 0, "clsig_made": 0, "clsig_used": 0, "islock_made": 0, "islock_used": 0, "mixes": [], "mixing": "", "waiting": {}}
    parts = []
    try:
        old = Path(f"{path}.1")
        inode = path.stat().st_ino
        if inode != state["inode"]:
            if old.exists() and old.stat().st_ino == state["inode"]:
                parts.append((old, state["offset"]))
            state["inode"], state["offset"] = inode, 0
        elif path.stat().st_size < state["offset"]:
            state["offset"] = 0
        parts.append((path, state["offset"]))
    except OSError:
        return totals(state)
    locks = {sha256(sha256(CLSIG + h.to_bytes(4, "little")).digest()).digest()[::-1].hex() for h in range(max(0, tip - 3000), tip + 3)}
    waiting = state["waiting"]
    for part, offset in parts:
        with open(part, "rb") as f:
            f.seek(offset)
            for line in f:
                if not line.endswith(b"\n"):
                    break
                offset += len(line)
                if b"CommitFinalTransaction -- finalTransaction=" in line:
                    state["mixing"] = line.partition(b"finalTransaction=")[2][:64].decode("ascii", "replace")
                elif b"CommitFinalTransaction -- COMPLETED" in line:
                    state["mixes"].append(state["mixing"])
                if m := LINE.search(line):
                    what = m[2].decode()
                    if m[1].startswith(b"created"):
                        # InstantSend's quorums sign locks and their inputs, and nothing else.
                        kind = "clsig" if what in locks else "islock" if re.search(rb"llmqType=(?:5|103|104|105),", line) else None
                        if kind and what not in waiting:
                            state[f"{kind}_made"] += 1
                            waiting[what] = kind
                    elif kind := waiting.pop(what, None):
                        state[f"{kind}_used"] += 1
    state["offset"] = offset
    while len(waiting) > 5000:
        del waiting[next(iter(waiting))]
    memory.with_suffix(".tmp").write_text(json.dumps(state))
    memory.with_suffix(".tmp").replace(memory)
    return totals(state)


def totals(state):
    return {k: v for k, v in state.items() if k not in ("inode", "offset", "waiting", "mixing")}


def sample(node):
    program = "rdashd" if node.external else node.serving()
    row = {"program": program, "drill": node.drill, "evonode": node.evonode, "pro_tx_hash": node.pro_tx_hash}
    if program is None:
        return row
    ask = lambda *words: answer([*node.cli(program), *words])
    if not node.external:
        unit = show(node.unit(program), "ActiveState", "NRestarts", "MainPID", "ActiveEnterTimestamp")
        row |= {"unit": unit["ActiveState"], "restarts": int(unit["NRestarts"] or 0), "pid": int(unit["MainPID"] or 0), "since": unit["ActiveEnterTimestamp"]}
        row["disk_free_gb"] = round(shutil.disk_usage(node.data(program)).free / 1e9, 1)
        try:
            row["rss_mb"] = int(re.search(r"VmRSS:\s+(\d+)", Path(f"/proc/{row['pid']}/status").read_text())[1]) // 1024
        except (OSError, TypeError):
            pass
    chain, status = ask("getblockchaininfo"), ask("masternode", "status")
    if isinstance(chain, dict):
        row |= {"height": chain["blocks"], "hash": chain["bestblockhash"], "warnings": chain["warnings"]}
        row["version"] = (ask("getnetworkinfo") or {}).get("subversion")
        row["log"] = read_log(node, program, chain["blocks"])
    row["state"] = status.get("state") if isinstance(status, dict) else None
    if node.drill:
        log = RECORD / f"swap-{node.name}/hotswap.log"
        row["swaps"] = [line for line in log.read_text().splitlines() if "NOTE: if service managers" in line or " since height " in line or "PERSON" in line
                        or ": back to " in line or " is READY " in line or "all key shares are back" in line] if log.exists() else []
    return row


def swap_settings(node):
    if not node.drill:
        sys.exit(f"{node.name} has no `drill = true`")
    text = [f'pro_tx_hash = "{node.pro_tx_hash}"', f'record = "{RECORD}/swap-{node.name}"']
    for program in "dashd", "rdashd":
        cli = lambda mode: json.dumps(node.cli(program, mode))
        sync = ["runuser", "-u", program, "--", f"/usr/bin/{program}", "-daemon", *node.cli(program, "sync")[1:]]
        text += [f"[{program}]", f'lock = "{node.netdir(program)}/.lock"', f'serve_conf = "{node.etc(program)}/serve.conf"',
                 f'serve_start = ["systemctl", "start", "{node.unit(program)}"]', f'serve_stop = ["systemctl", "stop", "{node.unit(program)}"]',
                 f"serve_cli = {cli('serve')}", f'sync_conf = "{node.etc(program)}/sync.conf"', f"sync_start = {json.dumps(sync)}", f"sync_cli = {cli('sync')}"]
    print("\n".join(text))


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("fleet")
    parser.add_argument("command", choices=["install", "key", "check", "swap-settings", "sample"])
    parser.add_argument("what", nargs="*")
    parser.add_argument("--dashd")
    args = parser.parse_args()
    fleet = tomllib.loads(Path(args.fleet).read_text())
    if fleet["network"] == "mainnet" or fleet["network"].partition("=")[0] not in ("testnet", "devnet", "regtest"):
        sys.exit("testnet, a devnet or regtest only")
    nodes = [Masternode(fleet, entry) for entry in fleet["masternode"]]
    own = [n for n in nodes if not n.external]
    if len({n.name for n in nodes}) < len(nodes) or len({n.port for n in own}) < len(own):
        sys.exit("two masternodes have the same name or port")
    named = {n.name: n for n in nodes}
    if args.command == "install":
        install(own, *args.what, args.dashd)
    elif args.command == "key":
        set_key(named[args.what[0]])
    elif args.command == "check":
        sys.exit(0 if all([check(fleet, named[name]) for name in args.what or named]) else 1)
    elif args.command == "swap-settings":
        swap_settings(named[args.what[0]])
    else:
        RECORD.mkdir(mode=0o700, exist_ok=True)
        print(json.dumps({"t": int(time.time()), "nodes": {n.name: sample(n) for n in nodes}}))


if __name__ == "__main__":
    main()
