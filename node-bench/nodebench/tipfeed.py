"""The blocks that follow the frozen seed's tip on mainnet or testnet, and a scripted P2P peer that gives them to a
node one at a time (mn-tip-mainnet, mn-tip-testnet).

    <ROOT>/data/fixtures/tip-<main|test>-<height of the seed's tip>/
        blocks.bin   the raw blocks one after another, in height order
        meta.json    the seed's tip, height, hash and size of each block, and the network's signed spork messages

The fixture is made once: a clone of the seed syncs from the real network with Dash Core v24.0.7 and stops itself at
the last height. The node under test has no network to get the sporks from, and without them DKGs, ChainLocks and
InstantSend are off (spork.h:66-72), so the peer sends them too. Mainnet fixes the values in the code
(spork.cpp:173-181), and its fixture has no messages when the synced clone got none. Message framing comes from the
CJ1 transcript harness, as in coinjoin.py.
"""

import collections
import fcntl
import hashlib
import json
import os
import socket
import struct
import threading
import time
from dataclasses import dataclass

from . import coinjoin, paths
from .impls import CHAIN_LABEL, Node, NodeConfig, clone_datadir
from .results import write_json
from .scenarios import common

BLOCKS = 576  # a day of 2.5-minute blocks
SYNC_TIMEOUT = 3 * 3600
MESSAGE_TIMEOUT = 120
HEADER = 80
MSG_BLOCK = 2  # inventory type


class BadFixture(RuntimeError):
    """The prepared blocks are missing, damaged or not the ones after the seed's tip."""


class FeedFailed(RuntimeError):
    """The node did not take a block from the peer."""


@dataclass
class TipBlock:
    height: int
    hash: str
    raw: bytes

    @property
    def header(self):
        return self.raw[:HEADER]


@dataclass
class Tip:
    """The fixture: the blocks, and the sporks as raw messages and as `spork show` prints their values."""
    blocks: list
    sporks: list
    spork_values: dict


# ---- the prepared blocks


def fixture_dir(chain, parent_height):
    return paths.data_dir("fixtures", f"tip-{chain}-{parent_height}")


def save(d, chain, parent, tip, **origin):
    """Write the fixture directory `d`: the blocks of `tip` follow `parent` ({'height', 'tip'})."""
    raw = b"".join(b.raw for b in tip.blocks)
    with open(os.path.join(d, "blocks.bin"), "wb") as f:
        f.write(raw)
    write_json(os.path.join(d, "meta.json"), {
        "chain": chain, "parent": {"height": parent["height"], "tip": parent["tip"]},
        "sha256": hashlib.sha256(raw).hexdigest(),
        "blocks": [{"height": b.height, "hash": b.hash, "size": len(b.raw)} for b in tip.blocks],
        "sporks": [s.hex() for s in tip.sporks], "spork_values": tip.spork_values,
        "created_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()), **origin})


def load(d, chain, parent, count):
    """The fixture `d` with its first `count` blocks, checked to follow `parent` without a gap."""
    try:
        with open(os.path.join(d, "meta.json")) as f:
            meta = json.load(f)
        with open(os.path.join(d, "blocks.bin"), "rb") as f:
            data = f.read()
        if (meta["chain"], meta["parent"]["height"], meta["parent"]["tip"]) != (chain, parent["height"],
                                                                               parent["tip"]):
            raise BadFixture(f"{d} follows block {meta['parent']} of chain {meta['chain']}, not {parent['height']} "
                             f"{parent['tip']} of {chain}")
        if hashlib.sha256(data).hexdigest() != meta["sha256"]:
            raise BadFixture(f"{d}: blocks.bin is not the file meta.json describes")
        out, at = [], 0
        for b in meta["blocks"]:
            out.append(TipBlock(b["height"], b["hash"], data[at:at + b["size"]]))
            at += b["size"]
        sporks, values = [bytes.fromhex(s) for s in meta["sporks"]], meta["spork_values"]
        check_chain(out, parent)
    except (OSError, ValueError, KeyError, TypeError) as e:
        raise BadFixture(f"cannot read the blocks in {d}: {e!r}") from e
    if at != len(data):
        raise BadFixture(f"{d}: blocks.bin has {len(data)} bytes, its blocks {at}")
    if len(out) < count:
        raise BadFixture(f"{d} holds {len(out)} blocks, not {count}: use a smaller --reps, or move the directory away "
                         "so that a longer one is made")
    return Tip(out[:count], sporks, values)


def check_chain(blocks, parent):
    """Each block names the one before it, from `parent` on."""
    height, tip = parent["height"], parent["tip"]
    for b in blocks:
        if b.height != height + 1:
            raise BadFixture(f"block {b.height} comes after block {height}")
        if len(b.raw) <= HEADER or b.raw[4:36] != bytes.fromhex(tip)[::-1]:
            raise BadFixture(f"block {b.height} does not build on {tip}")
        if len(bytes.fromhex(b.hash)) != 32:
            raise BadFixture(f"block {b.height} has the hash {b.hash}")
        height, tip = b.height, b.hash


def check_sporks(chain, sporks):
    """A testnet node is nothing without the network's signed messages. On mainnet every spork's value is fixed
    (spork.cpp:173-181) and a node that never got a message is complete."""
    if chain != "main" and not sporks:
        raise RuntimeError(f"the synced clone has no sporks from the {CHAIN_LABEL[chain]} network")


def ensure(ctx, chain, parent, count):
    """The fixture with the first `count` blocks after `parent`; makes it when there is none."""
    d = fixture_dir(chain, parent["height"])
    os.makedirs(os.path.dirname(d), exist_ok=True)
    with open(d + ".lock", "w") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        if not os.path.exists(d):
            fetch(ctx, d, chain, parent, max(count, BLOCKS))
    return load(d, chain, parent, count)


def fetch(ctx, d, chain, parent, count):
    """Sync a clone of the dashd seed `count` blocks on from the real network and save them."""
    impl, last = coinjoin.controller_impl(), parent["height"] + count
    datadir = os.path.join(ctx.run_dir, "fixture-datadir")
    ctx.log(f"fetching the {count} {CHAIN_LABEL[chain]} blocks after {parent['height']} from the network")
    clone_datadir(common.seed_datadir(chain), datadir)

    def node(**kw):
        return Node(impl, NodeConfig(chain=chain, datadir=datadir, txindex=True, dbcache_mib=300, par=4, **kw),
                    cpu_slice=ctx.aux_slice, stdout_path=os.path.join(ctx.run_dir, "fixture-stdout.log"))

    with node(extra=[f"-stopatheight={last}"]) as n:
        if not n.wait_exit(SYNC_TIMEOUT):
            raise RuntimeError(f"no {CHAIN_LABEL[chain]} block {last} from the network in {SYNC_TIMEOUT} s")
    with node(connect=["0"], extra=["-v2transport=0"]) as n:
        n.wait_ready()
        heights = range(parent["height"] + 1, last + 1)
        if n.rpc.getblockcount() < last or n.rpc.getblockhash(parent["height"]) != parent["tip"]:
            raise RuntimeError(f"the synced clone is at {n.rpc.getblockcount()}, not at {last} on top of the seed")
        hashes = n.rpc.batch([("getblockhash", [h]) for h in heights])
        blocks = [TipBlock(h, x, bytes.fromhex(n.rpc.getblock(x, 0))) for h, x in zip(heights, hashes, strict=True)]
        check_chain(blocks, parent)
        header = bytes.fromhex(n.rpc.getblockheader(parent["tip"], False))
        with TipPeer(chain, header, parent["height"], blocks) as peer:
            n.rpc.addnode(f"127.0.0.1:{peer.port}", "onetry")
            sporks = peer.ask_sporks()
        check_sporks(chain, sporks)
        tip = Tip(blocks, sporks, n.rpc.spork("show"))
    tmp = f"{d}.building-{os.getpid()}"
    os.makedirs(tmp)
    save(tmp, chain, parent, tip, generator=impl.describe())
    os.rename(tmp, d)


# ---- the peer


class TipPeer:
    """The only peer of the node under test, which connects to it (`-connect`). It announces a block with `headers`,
    as the node asks for with `sendheaders`, and serves it when the node asks for it. It sends `sporks` with the
    handshake."""

    def __init__(self, chain, parent_header, parent_height, blocks, sporks=()):
        h = coinjoin.transcripts()
        self.p2a, self.p2b, self.reader = h.p2a, h.p2b, h.Reader
        self.magic = h.p2a.MAGICS[CHAIN_LABEL[chain]]
        self.parent_height, self.blocks, self.sporks = parent_height, blocks, sporks
        self.node_sporks = []
        self.headers = [parent_header] + [b.header for b in blocks]
        # What a locator can name: the block before the seed's tip, the tip, and the blocks.
        known = [parent_header[4:36], blocks[0].raw[4:36]] + [bytes.fromhex(b.hash)[::-1] for b in blocks]
        self.after = {x: i for i, x in enumerate(known)}  # hash -> index in `headers` of the header that follows
        self.announced = 0
        self.received = collections.Counter()  # what the node sent, by command (and inventory type for getdata)
        self.error = None
        self.changed, self.sending = threading.Condition(), threading.Lock()
        self.ready, self.served, self.pong = False, set(), None
        self.announced_at, self.sent_at = {}, {}  # index in `blocks` -> unix time of the first `headers`, `block`
        self.sock = None
        self.listener = socket.create_server(("127.0.0.1", 0))
        self.port = self.listener.getsockname()[1]
        self.thread = threading.Thread(target=self._run, daemon=True)

    def __enter__(self):
        self.thread.start()
        return self

    def __exit__(self, *exc):
        for s in (self.sock, self.listener):
            if s:
                try:
                    s.shutdown(socket.SHUT_RDWR)
                except OSError:
                    pass
                s.close()
        self.thread.join(10)

    def _run(self):
        try:
            self.sock, _ = self.listener.accept()
            self.sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
            buf = b""
            while chunk := self.sock.recv(1 << 20):
                messages, buf = self.p2a.take_frames(buf + chunk, self.magic)
                for cmd, payload in messages:
                    self._on_message(cmd, payload)
            raise ConnectionError("the node closed the connection")
        except Exception as e:  # the feeding thread raises it
            with self.changed:
                self.error = e
                self.changed.notify_all()

    def _send(self, cmd, payload=b"", times=None, i=None):
        """`times[i]` becomes the time right before the first bytes of the first such message leave."""
        frame = self.p2a.frame(cmd, payload, self.magic)
        with self.sending:  # both threads send
            if times is not None:
                times.setdefault(i, time.time())
            self.sock.sendall(frame)

    def _on_message(self, cmd, payload):
        if cmd == "version":
            version = bytearray(self.p2b.version_payload(0, self.p2a.FULL))
            version[12:20] = struct.pack("<q", int(time.time()))  # the harness's own is its simulated time
            version[-38:-34] = struct.pack("<i", self.parent_height)
            self._send("version", bytes(version))
            self._send("verack")
        elif cmd == "ping":
            self._send("pong", payload)
        elif cmd in ("getheaders", "getheaders2"):
            self._send("headers", self.p2a.headers_payload(self.headers_after(payload)))
        elif cmd == "verack":
            for s in self.sporks:
                self._send("spork", s)
        with self.changed:
            if cmd == "verack":
                self.ready = True
            elif cmd == "spork":
                self.node_sporks.append(payload)
            elif cmd == "pong":
                self.pong = payload
            if cmd != "getdata":
                self.received[cmd] += 1
        if cmd == "getdata":
            self._on_getdata(payload)
        with self.changed:
            self.changed.notify_all()

    def headers_after(self, payload):
        """The answer to a `getheaders`: what this peer announced after the first locator hash it knows."""
        r = self.reader(payload)
        r.take(4)
        for x in [r.take(32) for _ in range(r.count())]:
            if x in self.after:
                return self.headers[self.after[x]:self.announced + 1]
        return []

    def _on_getdata(self, payload):
        r = self.reader(payload)
        for _ in range(r.count()):
            kind, x = int.from_bytes(r.take(4), "little"), r.take(32)
            i = self.after.get(x, 0) - 2  # the index in `blocks`
            known = kind == MSG_BLOCK and 0 <= i < self.announced
            if known:
                self._send("block", self.blocks[i].raw, self.sent_at, i)
            with self.changed:
                self.received[f"getdata {kind}"] += 1
                if known:
                    self.served.add(i)

    def wait(self, done, what, timeout=MESSAGE_TIMEOUT):
        with self.changed:
            if not self.changed.wait_for(lambda: self.error or done(), timeout):
                raise FeedFailed(f"{what}: not within {timeout} s; the node sent {dict(self.received)}")
            if self.error:
                raise FeedFailed(f"{what}: {self.error!r}; the node sent {dict(self.received)}")

    def wait_connected(self, timeout):
        self.wait(lambda: self.ready, "the node's handshake", timeout)

    def sync(self, nonce, what, timeout=MESSAGE_TIMEOUT):
        """Wait until the node has handled every message sent so far."""
        self._send("ping", nonce)
        self.wait(lambda: self.pong == nonce, what, timeout)

    def ask_sporks(self):
        """The spork messages the node has, for the fixture."""
        self.wait_connected(MESSAGE_TIMEOUT)
        self._send("getsporks")
        self.sync(b"getspork", "the answer after getsporks")
        return self.node_sporks

    def feed(self, i, rpc, timeout=MESSAGE_TIMEOUT):
        """Announce block `i`, serve it, and wait until it is the node's tip. The ping makes the first look at the
        tip late enough that one RPC call per block is the rule, and a slow node gets few more."""
        block = self.blocks[i]
        with self.changed:
            self.announced = i + 1
        self._send("headers", self.p2a.headers_payload([block.header]), self.announced_at, i)
        self.wait(lambda: i in self.served, f"the request for block {block.height}", timeout)
        self.sync(struct.pack("<Q", i + 1), f"the answer after block {block.height}", timeout)
        deadline, polls = time.monotonic() + timeout, 1
        while rpc.getbestblockhash() != block.hash:
            if time.monotonic() > deadline:
                raise FeedFailed(f"block {block.height} {block.hash} is not the node's tip after {timeout} s, but "
                                 f"{rpc.getbestblockhash()}")
            time.sleep(0.1)
            polls += 1
        return polls
