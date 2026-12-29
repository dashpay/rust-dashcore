#!/usr/bin/env python3
"""Compares a node with dashd over a real Tor network and a real I2P network that exist only on this machine.

    closed_nets.py --node target/release/rdashd --dashd .../dashd --work DIR [--tor PATH --tor-gencert PATH] [--i2pd PATH]

The script starts itself again in a network namespace that holds only `lo` and a dummy interface (it needs `sudo`), so
nothing reaches a public network. There it starts its own Tor network (three authorities and three relays, all exits, and
two clients) and its own I2P network (ten i2pd routers with a network id of their own), and on regtest compares:

* pairs of nodes: the onion or I2P address, one peer in each direction, a block in each direction, `getpeerinfo` and
  `getnetworkinfo` on both sides, and the same address after a restart;
* one node that knows an IPv4 address and an onion or I2P address: which of them it dials by itself for each
  `-onlynet`. The two nodes behind these addresses say who came to them;
* the `-onlynet` combinations that must stop the start, with their message.

Each result with the node is compared with the same result from dashd alone. Exit status 0: all equal.
"""

import argparse
import atexit
import base64
import concurrent.futures
import http.client
import itertools
import json
import os
import pathlib
import re
import shutil
import socket
import subprocess
import sys
import tempfile
import time
import zipfile

CLEAR_IP = "93.10.0.1"
ROUTERS = 10
MINER = "yVg3NBUHNEhgDceqwVUjsZHreC5PBHnUo9"
INSIDE = "CLOSED_NETS_INSIDE"
ENTER = """ip link set lo up; ip link add d0 type dummy; ip link set d0 up
for a in $1; do ip addr add $a/32 dev d0; done
u=$2; g=$3; shift 3; exec setpriv --reuid "$u" --regid "$g" --init-groups "$@\""""
PEER_FIELDS = ("network", "inbound", "connection_type", "transport_protocol_type", "relaytxes", "addr_relay_enabled",
               "servicesnames", "permissions", "version", "startingheight", "synced_headers", "synced_blocks",
               "bip152_hb_to", "bip152_hb_from")


def wait(f, timeout, what, step=0.25):
    end = time.monotonic() + timeout
    while True:
        value = f()
        if value:
            return value
        if time.monotonic() > end:
            raise TimeoutError(f"no {what} after {timeout} s")
        time.sleep(step)


def port_opens(address):
    host, port = address.split(":")
    with socket.socket() as s:
        return s.connect_ex((host, int(port))) == 0


class Processes:
    def __init__(self):
        self.running = []
        atexit.register(self.stop)

    def spawn(self, command, out, **options):
        with open(out, "a") as f:
            self.running.append(subprocess.Popen(command, stdout=f, stderr=subprocess.STDOUT, **options))

    def stop(self):
        for p in self.running:
            p.terminate()
        for p in self.running:
            try:
                p.wait(10)
            except subprocess.TimeoutExpired:
                p.kill()
                p.wait()
        self.running = []


class TorNet:
    name, suffix, key_file, port = "onion", ".onion", "onion_v3_private_key", 19899
    parallel = 20
    names = ["auth0", "auth1", "auth2", "relay0", "relay1", "relay2", "client0", "client1"]

    def __init__(self, opts, work):
        self.opts, self.work, self.processes = opts, work, Processes()
        self.ports = {n: 15000 + 10 * i for i, n in enumerate(self.names)}
        for n in self.names:
            (work / n / "keys").mkdir(mode=0o700, parents=True)
            (work / n).chmod(0o700)
        authorities = [self.authority(n) for n in self.names[:3]]
        for n in self.names:
            lines = self.common(n) + authorities + (self.client(n) if n.startswith("client") else self.relay(n))
            (work / n / "torrc").write_text("\n".join(lines) + "\n")

    def common(self, n):
        return ["TestingTorNetwork 1", f"Nickname {n}", f"DataDirectory {self.work / n}", "Address 127.0.0.1",
                f"Log notice file {self.work / n}/notice.log", "PathsNeededToBuildCircuits 0.67", "ShutdownWaitLength 0",
                "TestingClientDownloadInitialDelay 0", "TestingServerDownloadInitialDelay 0"]

    def authority(self, n):
        port, keys = self.ports[n], self.work / n / "keys"
        subprocess.run([self.opts.tor_gencert, "--create-identity-key", "--passphrase-fd", "0", "-i", "authority_identity_key",
                        "-s", "authority_signing_key", "-c", "authority_certificate", "-m", "12", "-a", f"127.0.0.1:{port + 1}"],
                       cwd=keys, input=b"x\n", check=True, capture_output=True)
        v3 = re.search(r"^fingerprint (\w+)", (keys / "authority_certificate").read_text(), re.M)[1]
        stub = [f"DirAuthority stub orport=1 no-v2 v3ident={v3} 127.0.0.1:1 {'A' * 40}", f"ORPort 127.0.0.1:{port}"]
        (self.work / n / "torrc.first").write_text("\n".join(self.common(n) + stub) + "\n")
        out = subprocess.run([self.opts.tor, "-f", self.work / n / "torrc.first", "--list-fingerprint", "--quiet"],
                             capture_output=True, text=True, check=True).stdout
        fingerprint = out.split(" ", 1)[1].replace(" ", "").strip()
        return f"DirAuthority {n} orport={port} no-v2 v3ident={v3} 127.0.0.1:{port + 1} {fingerprint}"

    def relay(self, n):
        port = self.ports[n]
        lines = [f"ORPort 127.0.0.1:{port}", f"DirPort 127.0.0.1:{port + 1}", "SocksPort 0", "ContactInfo none",
                 "AssumeReachable 1", "ExitRelay 1", "ExitPolicyRejectPrivate 0", "ExitPolicy accept *:*"]
        if n.startswith("auth"):
            lines += ["AuthoritativeDirectory 1", "V3AuthoritativeDirectory 1", "V3AuthVotingInterval 20", "V3AuthVoteDelay 4",
                      "V3AuthDistDelay 4", "TestingV3AuthInitialVotingInterval 20", "TestingV3AuthInitialVoteDelay 4",
                      "TestingV3AuthInitialDistDelay 4", "TestingDirAuthVoteExit *", "TestingDirAuthVoteHSDir *",
                      "TestingDirAuthVoteGuard *", "TestingMinExitFlagThreshold 0", "MinUptimeHidServDirectoryV2 0"]
        return lines

    def client(self, n):
        return [f"SocksPort {self.address(n)}", f"ControlPort {self.address(n, 1)}", "CookieAuthentication 1"]

    def address(self, n, offset=0):
        return f"127.0.0.1:{self.ports[n] + offset}"

    def start(self):
        for n in self.names:
            self.processes.spawn([self.opts.tor, "-f", self.work / n / "torrc"], self.work / n / "out")
        for n in ("client0", "client1"):
            wait(lambda: self.ready(n), 180, f"bootstrap of {n}", 0.5)

    def ready(self, n):
        log, consensus = self.work / n / "notice.log", self.work / n / "cached-microdesc-consensus"
        return (log.exists() and "Bootstrapped 100%" in log.read_text(errors="replace") and consensus.exists()
                and len(re.findall(r"^r ", consensus.read_text(errors="replace"), re.M)) == 6)

    def reachable(self, address):
        """Whether client 0 reaches the onion service. A client asked before the descriptor is out gives up for a while."""
        host = address.encode()
        with socket.create_connection(("127.0.0.1", self.ports["client0"]), timeout=60) as s:
            s.sendall(b"\5\1\0")
            s.recv(2)
            s.sendall(b"\5\1\0\3" + bytes([len(host)]) + host + self.port.to_bytes(2, "big"))
            return s.recv(10)[1:2] == b"\0"

    def pair_options(self, side):
        n = f"client{side}"
        return [f"-proxy={self.address(n)}", f"-torcontrol={self.address(n, 1)}", "-listenonion=1"]

    def cases(self):
        proxy, control = f"-proxy={self.address('client0')}", f"-torcontrol={self.address('client0', 1)}"
        return {"onlynet=onion, a proxy": [proxy, "-listenonion=0", "-onlynet=onion"],
                "onlynet=onion, the proxy from the control port": [control, "-listenonion=1", "-onlynet=onion"],
                "onlynet=ipv4, a proxy": [proxy, "-listenonion=0", "-onlynet=ipv4"],
                "no onlynet, a proxy": [proxy, "-listenonion=0"]}

    def refused(self):
        proxy = f"-proxy={self.address('client0')}"
        return {"onlynet=onion without a proxy": ["-listenonion=0", "-onlynet=onion"],
                "onlynet=onion with noonion": [proxy, "-noonion", "-listenonion=0", "-onlynet=onion"],
                "onlynet=cjdns without cjdnsreachable": ["-listenonion=0", "-onlynet=cjdns"]}


class I2pNet:
    name, suffix, key_file, port = "i2p", ".b32.i2p", "i2p_private_key", 0
    parallel = 4  # one i2pd router stalls when many sessions are opened at once

    def __init__(self, opts, work):
        self.opts, self.work, self.processes = opts, work, Processes()
        self.env = dict(os.environ)
        if opts.i2pd_libs:
            self.env["LD_LIBRARY_PATH"] = opts.i2pd_libs

    def sam(self, side):
        return f"127.0.0.1:{17500 + ROUTERS - 2 + side}"

    def spawn(self, seeds):
        for i in range(ROUTERS):
            d, has_sam = self.work / f"router{i}", i >= ROUTERS - 2
            d.mkdir(mode=0o700, parents=True, exist_ok=True)
            off = "\n".join(f"[{s}]\nenabled = false" for s in ("http", "httpproxy", "socksproxy", "upnp", "nettime", "addressbook"))
            (d / "i2pd.conf").write_text(
                f"log = file\nlogfile = {d}/i2pd.log\nloglevel = info\nnetid = 77\nreservedrange = false\nnat = false\n"
                f"host = {101 + i}.10.0.1\naddress4 = {101 + i}.10.0.1\nport = {17000 + i}\nipv4 = true\nipv6 = false\n"
                f"bandwidth = X\nshare = 100\nfloodfill = {str(not has_sam).lower()}\n{off}\n"
                f"[reseed]\nurls =\nyggurls =\n" + (f"zipfile = {seeds}\n" if seeds else "threshold = 0\n") +
                f"[sam]\nenabled = {str(has_sam).lower()}\naddress = 127.0.0.1\nport = {17500 + i}\n")
            self.processes.spawn([self.opts.i2pd, f"--datadir={d}", f"--conf={d}/i2pd.conf"], d / "out", env=self.env)

    def start(self):
        """The first start only writes each router's description; the second gives every router all of them."""
        self.spawn(None)
        infos = [self.work / f"router{i}/router.info" for i in range(ROUTERS)]
        wait(lambda: all(f.exists() and f.stat().st_size for f in infos), 60, "router description")
        self.processes.stop()
        seeds = self.work / "seeds.zip"
        with zipfile.ZipFile(seeds, "w", zipfile.ZIP_DEFLATED) as z:
            for i, f in enumerate(infos):
                z.write(f, f"routerInfo-{i}.dat")
        self.spawn(seeds)
        for side in (0, 1):
            wait(lambda: port_opens(self.sam(side)), 60, "SAM port")

    def reachable(self, _address):
        """No probe: `dial`, and a node by itself, try an address again until it answers."""
        return True

    def pair_options(self, side):
        return [f"-i2psam={self.sam(side)}", "-listenonion=0"]

    def cases(self):
        sam = self.pair_options(0)
        return {"onlynet=i2p": [*sam, "-onlynet=i2p"], "onlynet=i2p, no incoming": [*sam, "-onlynet=i2p", "-i2pacceptincoming=0"],
                "onlynet=ipv4, a SAM proxy": [*sam, "-onlynet=ipv4"], "no onlynet, a SAM proxy": sam}

    def refused(self):
        return {"onlynet=i2p without a SAM proxy": ["-listenonion=0", "-onlynet=i2p"]}


class Node:
    ports = itertools.count(21000, 10)

    def __init__(self, work, name, binary, options, listen=None):
        port = next(self.ports)
        self.name, self.dir, self.rpc_port = name, work / name, port + 2
        self.dir.mkdir(mode=0o700, parents=True)
        self.command = [
            binary, "-regtest", f"-datadir={self.dir}", f"-bind={listen or f'127.0.0.1:{port}'}",
            f"-bind=127.0.0.1:{port + 1}=onion", f"-rpcport={self.rpc_port}", "-listen=1", "-dnsseed=0", "-fixedseeds=0",
            "-natpmp=0", "-debug=net", "-debug=tor", "-debug=i2p", "-debug=proxy", "-par=2", f"-uacomment={name}", *options]
        self.process = None
        atexit.register(self.kill)

    def spawn(self):
        with open(self.dir / "out", "a") as out:
            self.process = subprocess.Popen(self.command, stdout=out, stderr=subprocess.STDOUT)

    def start(self):
        self.spawn()
        wait(self.answers, 120, f"RPC of {self.name}")
        return self

    def answers(self):
        if self.process.poll() is not None:
            raise RuntimeError(f"{self.name} exited with {self.process.returncode}: {(self.dir / 'out').read_text()[-400:]}")
        try:
            return self("getblockcount") is not None
        except (OSError, RuntimeError, ValueError, http.client.HTTPException):
            return False

    def __call__(self, method, *params):
        cookie = (self.dir / "regtest/.cookie").read_bytes()
        connection = http.client.HTTPConnection("127.0.0.1", self.rpc_port, timeout=60)
        connection.request("POST", "/", json.dumps({"id": 1, "method": method, "params": params}),
                           {"Authorization": "Basic " + base64.b64encode(cookie).decode()})
        reply = json.loads(connection.getresponse().read())
        connection.close()
        if reply["error"]:
            raise RuntimeError(f"{method}: {reply['error']}")
        return reply["result"]

    def log(self):
        return (self.dir / "regtest/debug.log").read_text(errors="replace")

    def local(self, suffix):
        return next((a for a in self("getnetworkinfo")["localaddresses"] if a["address"].endswith(suffix)), None)

    def peers(self, inbound):
        return [p for p in self("getpeerinfo") if p["inbound"] == inbound and p["version"]]

    def stop(self):
        self("stop")
        return self.process.wait(90)

    def kill(self):
        if self.process and self.process.poll() is None:
            self.process.kill()
            self.process.wait()


def networks(node):
    return {n["name"]: [n["limited"], n["reachable"], bool(n["proxy"]), n["proxy_randomize_credentials"]]
            for n in node("getnetworkinfo")["networks"]}


def dial(x, y, target):
    """An address may be out a little before its network knows it: dial again until the peer answers."""
    end = time.monotonic() + 180
    while time.monotonic() < end:
        x("addnode", target, "onetry")
        try:
            return wait(lambda: x.peers(False) and y.peers(True), 20, "peer")
        except TimeoutError:
            pass
    raise TimeoutError(f"{x.name} never reached {y.name}")


def settled(y, x):
    """The inbound and the outbound peer once both sides have asked for compact blocks, or after 10 s."""
    end = time.monotonic() + 10
    while True:
        both = y.peers(True)[0], x.peers(False)[0]
        if all(p[k] for p in both for k in ("bip152_hb_to", "bip152_hb_from")) or time.monotonic() > end:
            return both
        time.sleep(0.25)


def pair(net, work, kinds, binaries):
    nodes = [Node(work, f"{net.name}-pair-{'-'.join(kinds)}-{side}", binaries[kind], [*net.pair_options(side), "-connect=0"])
             for side, kind in enumerate(kinds)]
    for n in nodes:
        n.start()
    nodes[0]("generatetoaddress", 1, MINER)
    address = [wait(lambda: n.local(net.suffix), 120, f"address of {n.name}") for n in nodes]
    result = {"port and score": [[a["port"], a["score"]] for a in address], "networks": [networks(n) for n in nodes]}
    for out, into in ((0, 1), (1, 0)):
        x, y = nodes[out], nodes[into]
        wait(lambda: net.reachable(address[into]["address"]), 120, "way to the address", 2)
        target = f"{address[into]['address']}:{address[into]['port']}"
        dial(x, y, target)
        tips = lambda: x("getbestblockhash") == y("getbestblockhash")
        wait(tips, 60, "equal tips")
        for miner, other in ((y, x), (x, y)):
            miner("generatetoaddress", 1, MINER)
            wait(tips, 60, f"block of {miner.name}")
            # A node counts a peer's block on its next pass over the peers, and not once its own tip is ahead.
            wait(lambda: other("getpeerinfo")[0]["synced_blocks"] == other("getblockcount"), 60, f"count of {other.name}")
        seen_in, seen_out = settled(y, x)
        result[f"{out} to {into}"] = {
            "out": {k: seen_out.get(k) for k in PEER_FIELDS}, "in": {k: seen_in.get(k) for k in PEER_FIELDS},
            "inbound address": "the dialler's" if seen_in["addr"].startswith(address[out]["address"]) else seen_in["addr"].split(":")[0],
            "connections": [[n("getnetworkinfo")[k] for k in ("connections_in", "connections_out")] for n in nodes]}
        x("disconnectnode", target)
        wait(lambda: not x("getpeerinfo") and not y("getpeerinfo"), 60, "disconnect")
    for side, n in enumerate(nodes):
        stopped = n.stop()
        n.start()
        key = n.dir / "regtest" / net.key_file
        result[f"restart {side}"] = {
            "exit": stopped, "same address": wait(lambda: n.local(net.suffix), 120, "address after a restart") == address[side],
            "key file": oct(key.stat().st_mode & 0o777)}
        n.stop()
    return result


def dials(net, work, kind, name, options, binaries, clear, hidden, address):
    n = Node(work, re.sub(r"\W+", "-", f"{net.name} {kind} {name}"), binaries[kind], options).start()
    for host, port in ((CLEAR_IP, 19899), (address, net.port)):
        if not n("addpeeraddress", host, port)["success"]:
            raise RuntimeError(f"{host} was not added")
    seen, want = set(), 1 if name.startswith("onlynet") else 2
    def both():
        seen.update((p["network"], p["connection_type"]) for p in n.peers(False))
        return len({network for network, _ in seen}) >= want
    wait(both, 150, f"peer of {n.name}")
    end = time.monotonic() + 25
    while time.monotonic() < end:
        both()
        time.sleep(0.5)
    result = {"outbound peers": sorted(seen), "came to the IPv4 node": f"({n.name})" in clear.log(),
              f"came to the {net.name} node": f"({n.name})" in hidden.log(), "networks": networks(n),
              "own address": bool(n.local(net.suffix)), "same tip": n("getbestblockhash") == hidden("getbestblockhash")}
    n.stop()
    return result


def refusal(net, work, kind, name, options, binaries):
    n = Node(work, re.sub(r"\W+", "-", f"{net.name} {kind} {name}"), binaries[kind], options)
    n.spawn()
    code = n.process.wait(60)
    text = sorted({re.sub(r"^\d{4}-\S+Z ", "", l) for l in (n.dir / "out").read_text().splitlines() if "Error" in l})
    if code == 0 or not any("(-onlynet=" in l for l in text):
        raise RuntimeError(f"exit {code} without a refusal: {text}")
    return {"exit": code, "text": text}


def run(net, work, binaries):
    begin = time.monotonic()
    net.start()
    print(f"{net.name}: network ready after {time.monotonic() - begin:.0f} s", flush=True)
    clear = Node(work, f"{net.name}-clear", binaries["dashd"], ["-connect=0", "-listenonion=0"], f"{CLEAR_IP}:19899").start()
    hidden = Node(work, f"{net.name}-hidden", binaries["dashd"], [*net.pair_options(1), "-connect=0"]).start()
    hidden("generatetoaddress", 1, MINER)
    clear("submitblock", hidden("getblock", hidden("getbestblockhash"), 0))
    address = wait(lambda: hidden.local(net.suffix), 120, "address of the hidden node")["address"]
    wait(lambda: net.reachable(address), 120, "way to the hidden node", 2)
    kinds, jobs = ("dashd", "node"), {}
    with concurrent.futures.ThreadPoolExecutor(net.parallel) as pool:
        for a in kinds:
            for b in kinds:
                jobs["pair", f"{a}-{b}"] = pool.submit(pair, net, work, (a, b), binaries)
        for kind in kinds:
            for name, options in net.cases().items():
                jobs[name, kind] = pool.submit(dials, net, work, kind, name, options, binaries, clear, hidden, address)
            for name, options in net.refused().items():
                jobs[name, kind] = pool.submit(refusal, net, work, kind, name, options, binaries)
    results = {}
    for key, job in jobs.items():
        try:
            results[key] = job.result()
        except Exception as e:
            results[key] = {"error": f"{key}: {e!r}"}
    clear.stop()
    hidden.stop()
    net.processes.stop()
    equal = True
    for (name, kind), result in results.items():
        reference = results[name, "dashd-dashd" if name == "pair" else "dashd"]
        if result is reference:
            print(f"{net.name}: {name}, {kind}: {json.dumps(result)}")
            equal &= "error" not in result
        elif result == reference:
            print(f"{net.name}: {name}, {kind}: equal")
        else:
            print(f"{net.name}: {name}, {kind}: DIFFERENT: {json.dumps(result)}")
            equal = False
    return equal


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--node", required=True)
    parser.add_argument("--dashd", required=True)
    parser.add_argument("--work", required=True, help="an existing directory; the run gets a directory of its own in it")
    parser.add_argument("--tor", default=shutil.which("tor"))
    parser.add_argument("--tor-gencert", default=shutil.which("tor-gencert"))
    parser.add_argument("--i2pd", default=shutil.which("i2pd"))
    parser.add_argument("--i2pd-libs", help="LD_LIBRARY_PATH for an i2pd unpacked without its libraries")
    parser.add_argument("--only", choices=("onion", "i2p"))
    opts = parser.parse_args()
    nets = [n for n in (TorNet, I2pNet) if opts.only in (None, n.name)]
    if (TorNet in nets and not (opts.tor and opts.tor_gencert)) or (I2pNet in nets and not opts.i2pd):
        parser.error("no tor, tor-gencert or i2pd: name them, or use --only")
    if INSIDE not in os.environ:
        addresses = " ".join([CLEAR_IP] + [f"{101 + i}.10.0.1" for i in range(ROUTERS)])
        os.execvp("sudo", ["sudo", "unshare", "-n", "--", "bash", "-c", ENTER, "enter", addresses, str(os.getuid()), str(os.getgid()),
                           "env", f"{INSIDE}=1", f"PATH={os.environ['PATH']}", sys.executable, "-B", *map(str, sys.argv)])
    for key in ("node", "dashd", "tor", "tor_gencert", "i2pd"):
        if getattr(opts, key):
            setattr(opts, key, os.path.abspath(getattr(opts, key)))
    work = pathlib.Path(tempfile.mkdtemp(dir=os.path.abspath(opts.work), prefix="closed-nets-"))
    print(f"work directory: {work}", flush=True)
    binaries = {"dashd": opts.dashd, "node": opts.node}
    equal = [run(n(opts, work / f"net-{n.name}"), work, binaries) for n in nets]
    print("all equal" if all(equal) else "NOT all equal")
    sys.exit(not all(equal))


if __name__ == "__main__":
    main()
