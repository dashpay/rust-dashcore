#!/usr/bin/env python3
"""Capture the v24.0.0 final-regtest getqrinfo limit transcript.

This uses the P4b transcript tool's P2a node, peer, framing and settling helpers. The two
requests are emitted with Core's wire encoding: a truncated request and 4,097 base hashes.
Dynamic version nonces and ping payloads are normalized like transcript replay, and trailing whitespace is stripped, so reruns are byte-reproducible.

With --rotation, it captures dashd's getmnlistd and getqrinfo replies on the DIP0024 rotation
chain rdashd/tests/data/p6b2-rotation: dashd v24.0.2 (G9_ROTATION_DASHD) starts on a copy of the
fixture with its consensus arguments and its PROVENANCE mock time, and each inbound peer
handshakes at its own protocol version before its requests. The `chain` lines are left out: the
fixture is the chain. rdashd/tests/dashd_evo_transcripts.rs replays the requests against rdashd
on an import of the same fixture.

Usage: capture.py OUT_DIR
       capture.py --rotation OUT_DIR
"""

import contextlib
import hashlib
import importlib.util
import json
import os
import pathlib
import re
import shutil
import struct
import subprocess
import sys
import time

ROOT = pathlib.Path(__file__).resolve().parents[3]
P4B = ROOT / "contrib/node/p4b-transcripts/capture.py"
spec = importlib.util.spec_from_file_location("p4b_capture", P4B)
p4b = importlib.util.module_from_spec(spec)
spec.loader.exec_module(p4b)
p2a = p4b.p2a

DASHD = os.environ.get(
    "P2A_DASHD", str(pathlib.Path.home() / ".rust-dashcore-test/dashcore-24.0.0/bin/dashd")
)
SIM_START = p2a.SIM_START


def oversized_getqrinfo():
    return b"\xfd\x01\x10" + bytes(4097 * 32) + bytes(32) + b"\x00"


@contextlib.contextmanager
def scenario(out_dir):
    node = p2a.Node("serve-qrinfo-limits", 0, SIM_START)
    try:
        t = p2a.Transcript(
            "serve-qrinfo-limits",
            node,
            ["Malformed and oversized getqrinfo requests from separate inbound peers."],
            ibd=True,
        )
        t.accept(1)
        t.handshake(1, p2a.FULL | p2a.BIT11)
        t.send(1, "getqrinfo", b"\x00")
        t.accept(2)
        t.handshake(2, p2a.FULL | p2a.BIT11)
        t.send(2, "getqrinfo", oversized_getqrinfo())
        yield t
    finally:
        node.stop()


def normalize(line):
    fields = line.split(" ")
    if len(fields) >= 4 and fields[0] == "<":
        command, payload = fields[2], bytearray.fromhex(fields[3])
        if command == "version":
            payload[72:80] = bytes(8)
            user_agent_len = payload[80]
            challenge = 81 + user_agent_len + 5
            payload[challenge:challenge + 32] = bytes(32)
            fields[3] = payload.hex()
        elif command == "ping":
            fields[3] = bytes(len(payload)).hex()
        line = " ".join(fields)
    return line.rstrip()


FIXTURE = ROOT / "rdashd/tests/data/p6b2-rotation"
ROTATION_DASHD = os.environ.get(
    "G9_ROTATION_DASHD", str(pathlib.Path.home() / ".rust-dashcore-test/dashcore-24.0.2/bin/dashd")
)
MNLISTDIFF_VERSIONS = [70221, 70225, 70227, 70228, 70229, 70230, 70242]
QRINFO_VERSIONS = [70221, 70225, 70227, 70228, 70229, 70235, 70236, 70242]


class FixtureNode(p2a.Node):
    """p2a's node, started on a copy of the rotation fixture with its arguments."""

    def __init__(self, name, index, mocktime, extra):
        self.name = name
        self.dir = p2a.ROOT / name
        shutil.rmtree(self.dir, ignore_errors=True)
        self.dir.mkdir(parents=True, mode=0o700)
        shutil.copytree(FIXTURE / "regtest", self.dir / "regtest")
        self.port = p2a.PORT_BASE + 2 * index
        self.rpc_port = p2a.PORT_BASE + 2 * index + 1
        self.chain = "regtest"
        self.args = [ROTATION_DASHD, f"-datadir={self.dir}", "-regtest", "-server", "-listen=1",
                     "-listenonion=0", "-discover=0", "-dnsseed=0", "-fixedseeds=0", "-upnp=0",
                     "-natpmp=0", "-debug=net", "-logips", "-printtoconsole=0", f"-port={self.port}",
                     f"-bind=127.0.0.1:{self.port}", f"-rpcport={self.rpc_port}", "-rpcbind=127.0.0.1",
                     "-rpcallowip=127.0.0.1", "-rpcuser=p2a", "-rpcpassword=p2a",
                     f"-mocktime={mocktime}", *extra]
        self.stderr = open(self.dir / "stderr.txt", "wb")
        self.proc = subprocess.Popen(self.args, stdout=subprocess.DEVNULL, stderr=self.stderr)
        end = time.time() + 900
        while True:
            try:
                self.rpc("getblockcount")
                break
            except Exception:
                if self.proc.poll() is not None or time.time() > end:
                    raise RuntimeError(f"{name}: dashd did not start; see {self.dir}/stderr.txt")
                time.sleep(0.5)


def fixture_args():
    """The fixture's consensus and dashd-only arguments, and its PROVENANCE mock time."""
    meta = json.loads((FIXTURE / "fixture.json").read_text())
    mocktime = re.search(r"^- mocktime: (\d+)$", (FIXTURE / "PROVENANCE.md").read_text(), re.M)
    return meta["consensus"] + meta["core_only"] + meta["both"], int(mocktime.group(1)), meta


def rotation_transcript(name, node, mocktime, notes):
    info = node.rpc("getnetworkinfo")
    sums = hashlib.sha256((FIXTURE / "SHA256SUMS.json").read_bytes()).hexdigest()
    args = " ".join(a for a in node.args[1:] if not a.startswith(("-datadir", "-rpc")))
    t = p2a.Transcript.__new__(p2a.Transcript)
    t.name, t.node, t.peers = name, node, {}
    t.lines = [f"# {name}: dashd {info['subversion']} ({info['version']}), {node.chain}, datadir "
               f"rdashd/tests/data/p6b2-rotation (SHA256SUMS.json sha256 {sums}), -mocktime={mocktime}",
               f"# args: {args}"]
    t.lines += [f"# {n}" for n in notes]
    t.lines.append(f"mocktime {mocktime}")
    t.lines.append(f"ibd {int(node.rpc('getblockchaininfo')['initialblockdownload'])}")
    return t


def handshake_at(t, n, version):
    payload = struct.pack("<i", version) + p2a.version_payload(p2a.FULL | p2a.BIT11, p2a.VERSION_NONCE + n)[4:]
    t.send(n, "version", payload)
    t.send(n, "verack")


def ser_hash(display_hex):
    return bytes.fromhex(display_hex)[::-1]


def getmnlistd(base, block):
    return ser_hash(base) + ser_hash(block)


def getqrinfo(bases, block, extra_share):
    return p2a.compact(len(bases)) + b"".join(ser_hash(b) for b in bases) + ser_hash(block) + bytes([extra_share])


def rotation(out_dir):
    extra, mocktime, meta = fixture_args()
    p2a.DASHD = ROTATION_DASHD
    names = {}
    node = FixtureNode("serve-rotation", 0, mocktime, extra)
    try:
        assert node.rpc("getnetworkinfo")["version"] == 240002, "dashd v24.0.2"
        tip = node.rpc("getbestblockhash")
        count = node.rpc("getblockcount")
        assert (tip, count) == (meta["tip"], meta["height"]), (tip, count)
        genesis, b1 = node.rpc("getblockhash", 0), node.rpc("getblockhash", 1)
        hmc = node.rpc("getblockhash", count - count % 24 - 24 - 8)

        t = rotation_transcript("serve-mnlistdiff-rotation", node, mocktime, [
            f"getmnlistd from genesis and from H-C (height {count - count % 24 - 24 - 8}) to the tip, "
            f"one inbound peer per protocol version: {', '.join(map(str, MNLISTDIFF_VERSIONS))}.",
        ])
        for n, version in enumerate(MNLISTDIFF_VERSIONS, 1):
            t.accept(n)
            handshake_at(t, n, version)
            t.send(n, "getmnlistd", getmnlistd(genesis, tip))
            t.send(n, "getmnlistd", getmnlistd(hmc, tip))
        names[t.name] = t

        t = rotation_transcript("serve-qrinfo-rotation", node, mocktime, [
            "getqrinfo for the tip with bases [genesis, H-C] and extraShare 0 and 1, one inbound peer "
            f"per protocol version: {', '.join(map(str, QRINFO_VERSIONS))}; at 70235 and 70242 also "
            "[H-C, block 1, H-C], and at 70242 no base.",
        ])
        for n, version in enumerate(QRINFO_VERSIONS, 1):
            t.accept(n)
            handshake_at(t, n, version)
            t.send(n, "getqrinfo", getqrinfo([genesis, hmc], tip, 0))
            t.send(n, "getqrinfo", getqrinfo([genesis, hmc], tip, 1))
            if version in (70235, 70242):
                t.send(n, "getqrinfo", getqrinfo([hmc, b1, hmc], tip, 0))
            if version == 70242:
                t.send(n, "getqrinfo", getqrinfo([], tip, 0))
        names[t.name] = t
    finally:
        node.stop()
    for name, t in names.items():
        for p in t.peers.values():
            if p.buf:
                raise p2a.FramingError(f"{name}: peer {p.n}: {len(p.buf)} bytes of an incomplete frame left")
            p.sock.close()
        path = out_dir / f"{name}.txt"
        path.write_text("\n".join(normalize(line) for line in t.lines) + "\n")
        print(f"{path}: {sum(1 for l in t.lines if l.startswith('<'))} node messages")


def main():
    if len(sys.argv) == 3 and sys.argv[1] == "--rotation":
        out_dir = pathlib.Path(sys.argv[2])
        out_dir.mkdir(parents=True, exist_ok=True)
        p2a.ROOT = out_dir / "nodes"
        p2a.PORT_BASE = int(os.environ.get("P2A_PORT_BASE", "32900"))
        p2a.QUIET = float(os.environ.get("P2A_QUIET", "0.5"))
        if not pathlib.Path(ROTATION_DASHD).is_file():
            raise SystemExit(f"dashd not found: {ROTATION_DASHD}")
        rotation(out_dir)
        return
    if len(sys.argv) != 2:
        raise SystemExit("usage: capture.py OUT_DIR | capture.py --rotation OUT_DIR")
    out_dir = pathlib.Path(sys.argv[1])
    out_dir.mkdir(parents=True, exist_ok=True)
    p2a.DASHD = DASHD
    p2a.ROOT = out_dir / "nodes"
    p2a.PORT_BASE = int(os.environ.get("P2A_PORT_BASE", "32900"))
    p2a.QUIET = float(os.environ.get("P2A_QUIET", "0.5"))
    if not pathlib.Path(DASHD).is_file():
        raise SystemExit(f"dashd not found: {DASHD}")
    with scenario(out_dir) as transcript:
        path = out_dir / "serve-qrinfo-limits.txt"
        path.write_text("\n".join(normalize(line) for line in transcript.lines) + "\n")
        print(f"{path}: {sum(1 for l in transcript.lines if l.startswith('<'))} node messages")


if __name__ == "__main__":
    main()
