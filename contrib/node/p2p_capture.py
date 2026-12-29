#!/usr/bin/env python3
"""Capture raw `mnlistdiff` / `qrinfo` wire payloads, or block headers, from a real Dash Core peer.

This is the only way to get these messages: dashd has no RPC that returns the wire encoding
(`protx diff` returns JSON). The payload bytes are written exactly as received, so the file is
byte-for-byte what Dash Core's `CSimplifiedMNListDiff` / `CQuorumRotationInfo` serializer produced
for this peer's negotiated protocol version.

Usage:
  p2p_capture.py --network mainnet --peer 127.0.0.1:27999 mnlistd BASE_HASH BLOCK_HASH OUT.bin
  p2p_capture.py --network mainnet --peer HOST:PORT qrinfo BLOCK_HASH EXTRA_SHARE OUT.bin [BASE_HASH...]
  p2p_capture.py --network mainnet --peer HOST:PORT headers FROM_HEIGHT FROM_HASH FIRST LAST OUT.bin
  p2p_capture.py --network testnet --peer HOST:PORT steps FROM_HEIGHT FROM_HASH DEPTH FLOOR_DEPTH OUT.json.gz
  (add --protocol N to announce another protocol version; see DEFAULT_PROTOCOL_VERSION)

IPv4 peers only. Hashes are given in the usual RPC (display, big-endian) hex form. A base hash of 64 zeros means
"from scratch". The tool prints the peer's user agent and protocol version so they can be recorded
in PROVENANCE.md. It sends no transactions, requests nothing but the one message, and disconnects.
`headers` sends only `getheaders`, from the block FROM_HASH at FROM_HEIGHT upward (2,000 headers per
reply), and writes the 80-byte headers FIRST..=LAST. It checks that the first header builds on
FROM_HASH and that each reply repeats the previous reply's last header; it hashes no header (X11),
so the links inside a reply are checked where the headers are read (dash-mnlist's `RigChain::new`).
`steps` sends `getheaders` as `headers` does, from FROM_HASH to the peer's tip, then `getmnlistd`
with a null base to the block DEPTH below the tip and `getmnlistd(h - 1, h)` for every block above
it to one below the tip, and writes the headers from FLOOR_DEPTH below the tip to that block with
the replies as a gzipped JSON fixture.
"""

import argparse
import gzip
import hashlib
import json
import os
import re
import socket
import struct
import sys
import time

MAGIC = {
    "mainnet": bytes.fromhex("bf0c6bbd"),
    "testnet": bytes.fromhex("cee2caff"),
}
# Protocol version announced in our `version` message. 70240 is what dash-spv sends. The version
# the peer settles on is min(ours, theirs) and changes what it replies: below 70236
# (EFFICIENT_QRINFO_VERSION) a `qrinfo` is built the legacy way: diffs are based only on the base
# hashes of the request, whereas the efficient construction also chains on the work blocks of the
# diffs it has already built (see BuildQuorumRotationInfo in Dash Core's llmq/snapshot.cpp).
DEFAULT_PROTOCOL_VERSION = 70240


def sha256d(b):
    return hashlib.sha256(hashlib.sha256(b).digest()).digest()


def compact(n):
    if n < 0xFD:
        return bytes([n])
    if n <= 0xFFFF:
        return b"\xfd" + struct.pack("<H", n)
    return b"\xfe" + struct.pack("<I", n)


def read_compact(buf, pos):
    first = buf[pos]
    if first < 0xFD:
        return first, pos + 1
    if first == 0xFD:
        return struct.unpack_from("<H", buf, pos + 1)[0], pos + 3
    return struct.unpack_from("<I", buf, pos + 1)[0], pos + 5


def netaddr(ip, port):
    return struct.pack("<Q", 0) + b"\x00" * 10 + b"\xff\xff" + socket.inet_aton(ip) + struct.pack(">H", port)


def frame(magic, command, payload):
    return (
        magic
        + command.encode().ljust(12, b"\x00")
        + struct.pack("<I", len(payload))
        + sha256d(payload)[:4]
        + payload
    )


def internal(display_hex):
    """RPC/display hex -> the 32 bytes in wire order."""
    return bytes.fromhex(display_hex)[::-1]


class Peer:
    def __init__(self, network, host, port, protocol=DEFAULT_PROTOCOL_VERSION, timeout=60):
        self.protocol = protocol
        self.network = network
        self.magic = MAGIC[network]
        self.sock = socket.create_connection((host, port), timeout=timeout)
        self.buf = b""
        self.host, self.port = host, port
        self.user_agent = None
        self.version = None
        self.start_height = None

    def send(self, command, payload=b""):
        self.sock.sendall(frame(self.magic, command, payload))

    def _read(self, n):
        while len(self.buf) < n:
            chunk = self.sock.recv(1 << 20)
            if not chunk:
                raise ConnectionError("peer closed the connection")
            self.buf += chunk
        out, self.buf = self.buf[:n], self.buf[n:]
        return out

    def recv(self):
        header = self._read(24)
        if header[:4] != self.magic:
            raise ValueError("bad network magic %s" % header[:4].hex())
        command = header[4:16].rstrip(b"\x00").decode()
        (length,) = struct.unpack("<I", header[16:20])
        payload = self._read(length)
        if sha256d(payload)[:4] != header[20:24]:
            raise ValueError("bad checksum on %s" % command)
        return command, payload

    def handshake(self):
        ua = b"/o4-vector-capture:0.1/"
        payload = (
            struct.pack("<iQq", self.protocol, 0, int(time.time()))
            + netaddr(self.host if self.host[0].isdigit() else "0.0.0.0", self.port)
            + netaddr("0.0.0.0", 0)
            + os.urandom(8)
            + compact(len(ua))
            + ua
            + struct.pack("<i", 0)
            + b"\x00"  # fRelay
            + os.urandom(32)  # mnauth challenge
            + b"\x00"  # not a masternode
        )
        self.send("version", payload)
        got_version = got_verack = False
        while not (got_version and got_verack):
            command, body = self.recv()
            if command == "version":
                self.version = struct.unpack_from("<i", body, 0)[0]
                pos = 4 + 8 + 8 + 26 + 26 + 8
                n, pos = read_compact(body, pos)
                # Without the comment some peers add after the version, which can name the node.
                self.user_agent = re.sub(r"\(.*?\)", "", body[pos : pos + n].decode(errors="replace"))
                self.start_height = struct.unpack_from("<i", body, pos + n)[0]
                got_version = True
                self.send("verack")
            elif command == "verack":
                got_verack = True
            elif command == "ping":
                self.send("pong", body)

    def request(self, command, payload, reply):
        self.send(command, payload)
        deadline = time.time() + 120
        while time.time() < deadline:
            cmd, body = self.recv()
            if cmd == reply:
                return body
            if cmd == "ping":
                self.send("pong", body)
            elif cmd == "reject":
                raise RuntimeError("peer rejected the request: %r" % body)
        raise TimeoutError("no %s reply" % reply)

    def close(self):
        try:
            self.sock.close()
        except OSError:
            pass


def get_headers(peer, height, locator, first, last):
    """The 80-byte headers first..=last above the block `locator` (wire order) at `height`. Each
    later request asks from the last header's parent, so its reply must repeat that header."""
    if not height < first <= last:
        raise RuntimeError("FIRST must be above FROM_HEIGHT and at most LAST")
    headers = []
    while height + len(headers) < last:
        payload = struct.pack("<I", peer.protocol) + compact(1) + locator + bytes(32)
        body = peer.request("getheaders", payload, "headers")
        n, pos = read_compact(body, 0)
        if len(body) != pos + 81 * n or any(body[pos + 81 * i + 80] for i in range(n)):
            raise RuntimeError("the reply is not %d headers with no transactions" % n)
        batch = [body[pos + 81 * i : pos + 81 * i + 80] for i in range(n)]
        if headers and batch[:1] != headers[-1:]:
            raise RuntimeError("the reply does not repeat header %d" % (height + len(headers)))
        if not headers and (not batch or batch[0][4:36] != locator):
            raise RuntimeError("the reply does not build on the block at %d" % height)
        headers += batch[1:] if headers else batch
        if len(batch) < 2:
            raise RuntimeError("the peer has no headers above %d" % (height + len(headers)))
        locator = batch[-1][4:36]
    return b"".join(headers[first - height - 1 : last - height])


def display(wire):
    return wire[::-1].hex()


def get_steps(peer, from_height, from_hash, depth, floor_depth, reconnect, per_connection=100):
    """A fixture in the `sb11-testnet` captures' form: the headers floor..=last, Core's
    `getmnlistd(null, first)` and `getmnlistd(h - 1, h)` for every h in first+1..=last, where first
    and floor are `depth` and `floor_depth` blocks below the peer's tip and last
    is one below the peer's tip (a block's hash is read from the next header's `prev_hash`). Every
    base is the peer's own header below the target, from its `headers` replies. A peer may answer
    only so many `getmnlistd`s on one connection (a public testnet peer answered 100), so after
    `per_connection` replies, or a connection that stops answering, the tool connects to the same
    peer again and goes on from the next request."""
    top = peer.start_height
    first, floor = top - depth, top - floor_depth
    if not from_height < floor < first < top:
        raise RuntimeError("want FROM_HEIGHT < tip - FLOOR_DEPTH < tip - DEPTH < tip %d" % top)
    raw = get_headers(peer, from_height, internal(from_hash), floor, top)
    headers = [raw[i : i + 80] for i in range(0, len(raw), 80)]
    last = top - 1
    # The hash of the block at floor + i is header floor + i + 1's prev_hash.
    by_height = {floor + i: h[4:36] for i, h in enumerate(headers[1:])}

    connections, lost, answered = [1], [0], [0]

    def mnlistd(base, height):
        nonlocal peer
        base_wire = bytes(32) if base is None else by_height[base]
        while True:
            if answered[0] == per_connection:
                peer.close()
                peer = reconnect()
                connections[0] += 1
                answered[0] = 0
            try:
                body = peer.request("getmnlistd", base_wire + by_height[height], "mnlistdiff")
                answered[0] += 1
                break
            except (OSError, ConnectionError) as e:
                lost[0] += 1
                if lost[0] == 5:
                    raise
                print("connection %d lost at %d (%s)" % (connections[0], height, type(e).__name__),
                      file=sys.stderr)
                answered[0] = per_connection
        if body[2:34] != base_wire or body[34:66] != by_height[height]:
            raise RuntimeError("the peer answered another request than %s to %d" % (base, height))
        return {"base_height": base, "height": height, "payload": body.hex()}

    genesis = mnlistd(None, first)
    steps = []
    for h in range(first + 1, last + 1):
        steps.append(mnlistd(h - 1, h))
        if h % 250 == 0:
            print("step diffs to %d of %d" % (h, last), file=sys.stderr)
    return {
        "network": peer.network,
        "floor": floor,
        "tip_height": last,
        "block_hashes": [display(by_height[h]) for h in range(floor, last + 1)],
        "headers": [h.hex() for h in headers[: last - floor + 1]],
        "diffs": {"from_genesis": [genesis], "step": steps},
        "provenance": {
            "captured_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
            "peer_protocol": peer.version,
            "peer_start_height": peer.start_height,
            "request": "P2P getheaders from the block at %d, then getmnlistd" % from_height,
            "connections": connections[0],
            "replies_per_connection": per_connection,
        },
    }


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--network", choices=sorted(MAGIC), required=True)
    ap.add_argument("--peer", required=True, help="host:port of a Dash Core node")
    ap.add_argument("--protocol", type=int, default=DEFAULT_PROTOCOL_VERSION,
                    help="protocol version to announce (default %(default)s)")
    sub = ap.add_subparsers(dest="what", required=True)
    m = sub.add_parser("mnlistd")
    m.add_argument("base")
    m.add_argument("block")
    m.add_argument("out")
    q = sub.add_parser("qrinfo")
    q.add_argument("block")
    q.add_argument("extra_share", type=int, choices=(0, 1))
    q.add_argument("out")
    q.add_argument("bases", nargs="*")
    h = sub.add_parser("headers")
    h.add_argument("from_height", type=int)
    h.add_argument("from_hash")
    h.add_argument("first", type=int)
    h.add_argument("last", type=int)
    h.add_argument("out")
    s = sub.add_parser("steps")
    s.add_argument("from_height", type=int)
    s.add_argument("from_hash")
    s.add_argument("depth", type=int)
    s.add_argument("floor_depth", type=int)
    s.add_argument("out")
    args = ap.parse_args()

    host, port = args.peer.rsplit(":", 1)
    peer = Peer(args.network, host, int(port), args.protocol)
    peers = [peer]
    try:
        peer.handshake()
        print("peer subver=%s protocol=%d" % (peer.user_agent, peer.version), file=sys.stderr)
        if args.what == "steps":
            def reconnect():
                again = Peer(args.network, host, int(port), args.protocol)
                peers.append(again)
                again.handshake()
                return again

            fixture = get_steps(peer, args.from_height, args.from_hash, args.depth, args.floor_depth, reconnect)
            body = json.dumps(fixture, indent=1, sort_keys=True).encode()
            with gzip.GzipFile(args.out, "wb", mtime=0) as f:
                f.write(body)
            with open(args.out, "rb") as f:
                print("%s: sha256=%s" % (args.out, hashlib.sha256(f.read()).hexdigest()), file=sys.stderr)
            return
        if args.what == "mnlistd":
            body = peer.request("getmnlistd", internal(args.base) + internal(args.block), "mnlistdiff")
            # version u16, then baseBlockHash and blockHash: the reply must be for this request.
            if body[2:34] != internal(args.base) or body[34:66] != internal(args.block):
                sys.exit("the peer answered a different request than the one sent")
        elif args.what == "headers":
            body = get_headers(peer, args.from_height, internal(args.from_hash), args.first, args.last)
        else:
            payload = compact(len(args.bases)) + b"".join(internal(b) for b in args.bases)
            payload += internal(args.block) + bytes([args.extra_share])
            body = peer.request("getqrinfo", payload, "qrinfo")
        with open(args.out, "wb") as f:
            f.write(body)
        print("%s: %d bytes sha256=%s" % (args.out, len(body), hashlib.sha256(body).hexdigest()), file=sys.stderr)
    finally:
        for p in peers:
            p.close()


if __name__ == "__main__":
    main()
