"""CoinJoin sessions against a masternode: the regtest network around the node under test, scripted participants
and the session they run.

The network is the pre-generated `regtest-mn` image (contrib/setup-dashd.py), on the real clock. Dash Core v24.0.7
is always its controller: it mines, funds and signs. The node under test syncs the image's chain from the controller
and takes over masternode 0 with that masternode's operator key. The participants are P2P clients in this process, so
both implementations serve identical work. Message framing and construction come from the CJ1 transcript harness
(contrib/node/cj1-transcripts/capture.py).
"""

import contextlib
import functools
import importlib.util
import json
import os
import selectors
import socket
import struct
import time
import types
from dataclasses import dataclass, field

from . import paths
from .impls import DashdImpl, Node, NodeConfig, clone_datadir
from .scenarios import common

CONTROLLER_VERSION = "v24.0.7"
IMAGE = "regtest-blockchain-v0.0.5/regtest-mn"
MASTERNODE = 0  # the image's masternode that the node under test takes over
POOL_MAX_PARTICIPANTS = 20  # regtest's nPoolMaxParticipants
DENOM = 16  # 0.00100001 DASH, the denomination the transcript harness funds
MSG_DSQ = 32  # inventory type
STATUS_ACCEPTED = 1
MSG_SUCCESS = 20
POOL_MESSAGES = ("ERR_ALREADY_HAVE", "ERR_DENOM", "ERR_ENTRIES_FULL", "ERR_EXISTING_TX", "ERR_FEES",
                 "ERR_INVALID_COLLATERAL", "ERR_INVALID_INPUT", "ERR_INVALID_SCRIPT", "ERR_INVALID_TX", "ERR_MAXIMUM",
                 "ERR_MN_LIST", "ERR_MODE", "ERR_NON_STANDARD_PUBKEY", "ERR_NOT_A_MN", "ERR_QUEUE_FULL", "ERR_RECENT",
                 "ERR_SESSION", "ERR_MISSING_TX", "ERR_VERSION", "MSG_NOERR", "MSG_SUCCESS", "MSG_ENTRIES_ADDED",
                 "ERR_SIZE_MISMATCH")
SESSION_TIMEOUT = 120  # above the queue, entry and signing timeouts together (30 + 30 + 15 s)
FUND_CHUNK = 250  # participants funded by one transaction
# Regtest's consistency checks measure the check, not the node (README "Regtest is configured like mainnet").
REGTEST_EXTRA = ["-persistmempool=0", "-checkmempool=0", "-checkblockindex=0", "-discover=0"]


class SessionFailed(RuntimeError):
    """A mixing session that did not end in MSG_SUCCESS for every participant."""


@functools.cache
def transcripts():
    """The CJ1 transcript harness as a module. Only its BLS functions need py_ecc; none is used here."""
    path = os.path.join(paths.REPO_ROOT, "contrib", "node", "cj1-transcripts", "capture.py")
    spec = importlib.util.spec_from_file_location("cj1_capture", path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def message_name(code):
    return POOL_MESSAGES[code] if 0 <= code < len(POOL_MESSAGES) else f"message {code}"


# ---- the work of one session, prepared before the clock starts


@dataclass
class Mix:
    clients: list  # per participant: its coin, collateral and destination (capture.fund)
    unsigned: bytes  # the final transaction the masternode must propose
    signed_inputs: list  # per participant: its input of that transaction, signed
    txid: str


def transaction_inputs(raw):
    """The serialized inputs of a transaction, and the bytes after them."""
    r = transcripts().Reader(raw)
    r.take(4)
    inputs = []
    for _ in range(r.count()):
        begin = r.pos
        r.take(36)
        r.varbytes()
        r.take(4)
        inputs.append(raw[begin:r.pos])
    return inputs, raw[r.pos:]


def make_mix(clients, signed):
    """The session of `clients`, whose final transaction `signed` carries every participant's signature. BIP69 fixes
    the order of its inputs and outputs, so it is known before the session starts."""
    h = transcripts()
    unsigned = h.mixed_tx(clients)
    expected, tail = transaction_inputs(unsigned)
    inputs, signed_tail = transaction_inputs(signed)
    if [i[:36] for i in inputs] != [i[:36] for i in expected] or signed_tail != tail or signed[:4] != unsigned[:4]:
        raise ValueError("the signer changed the final transaction")
    if any(len(i) <= len(e) for i, e in zip(inputs, expected, strict=True)):
        raise ValueError("the final transaction has an unsigned input")
    by_coin = {i[:36]: i for i in inputs}
    return Mix(clients, unsigned, [by_coin[h.txin(c)[:36]] for c in clients], h.sha256d(signed)[::-1].hex())


def collateral_txid(client):
    return transcripts().sha256d(client["collateral"])[::-1].hex()


def prepare_mixes(net, sizes):
    """Fund, build and sign one Mix per entry of `sizes` (its number of participants)."""
    h, rpc = transcripts(), net.wallet
    # What capture.fund and capture.signed_mix use of a network.
    adapter = types.SimpleNamespace(controller=types.SimpleNamespace(rpc=rpc.call), mine=net.mine)
    clients, need = [], sum(sizes)
    while len(clients) < need:
        chunk = h.fund(adapter, min(FUND_CHUNK, need - len(clients)))
        collaterals = [transaction_inputs(c["collateral"])[0][0] for c in chunk]
        # A later funding transaction must not spend these coins.
        rpc.lockunspent(False, [{"txid": c["txid"], "vout": c["vout"]} for c in chunk] + [
            {"txid": i[:32][::-1].hex(), "vout": struct.unpack("<I", i[32:36])[0]} for i in collaterals])
        clients += chunk
    mixes, at = [], 0
    for size in sizes:
        group = clients[at:at + size]
        at += size
        mixes.append(make_mix(group, h.signed_mix(adapter, group)))
    return mixes


# ---- one session


class Session:
    """The participants' side of one session, without I/O: `start` and `on_message` return the messages to send, as
    (participant, command, payload). Anything but the successful course raises SessionFailed.

    The first participant opens the queue; the others join once it is accepted. Each participant acts on the
    messages it received itself, like a wallet.
    """

    def __init__(self, mix, pro_tx_hash):
        self.mix = mix
        self.protx = bytes.fromhex(pro_tx_hash)[::-1]
        self.session_id = None
        self.steps = ["idle"] * len(mix.clients)
        self.times = {}  # step -> when the first participant, and when the last, reached it

    @property
    def done(self):
        return all(s == "done" for s in self.steps)

    def _reach(self, i, step, now):
        self.steps[i] = step
        first, _ = self.times.get(step, (now, now))
        self.times[step] = (first, now)

    def _join(self, i, now):
        self._reach(i, "joining", now)
        return i, "dsa", struct.pack("<i", DENOM) + self.mix.clients[i]["collateral"] + b"\x00"

    def _expect(self, i, step, what):
        if self.steps[i] != step:
            raise SessionFailed(f"participant {i} got {what} while {self.steps[i]}")

    def _same_session(self, i, session_id, what):
        if self.session_id is None and session_id > 0:
            self.session_id = session_id
        if session_id != self.session_id:
            raise SessionFailed(f"participant {i} got {what} of session {session_id}, not {self.session_id}")

    def start(self, now):
        return [self._join(0, now)]

    def on_message(self, i, cmd, payload, now):
        handler = {"dssu": self._status, "dsq": self._queue, "dsf": self._final, "dsc": self._complete}.get(cmd)
        if cmd == "closed":
            raise SessionFailed(f"the node closed participant {i}'s connection while {self.steps[i]}")
        if handler is None:
            return []
        try:
            return handler(i, payload, now)
        except (struct.error, ValueError, IndexError) as e:
            raise SessionFailed(f"participant {i} got a malformed {cmd}: {e}") from e

    def _status(self, i, payload, now):
        session_id, state, status, message = struct.unpack("<iiii", payload)
        if status != STATUS_ACCEPTED:
            raise SessionFailed(f"participant {i} was refused while {self.steps[i]}: {message_name(message)} "
                                f"(pool state {state})")
        if self.steps[i] in ("idle", "done"):
            raise SessionFailed(f"participant {i} got a status while {self.steps[i]}")
        self._same_session(i, session_id, "a status")
        if self.steps[i] != "joining":
            return []
        self._reach(i, "queued", now)
        return [self._join(j, now) for j in range(1, len(self.steps))] if i == 0 else []

    def _queue(self, i, payload, now):
        denom, = struct.unpack_from("<i", payload)
        ready = payload[44] == 1
        if denom != DENOM or payload[4:36] != self.protx:
            raise SessionFailed(f"participant {i} got a queue of another masternode or denomination")
        if not ready or self.steps[i] != "queued":
            return []
        self._reach(i, "entered", now)
        return [(i, "dsi", transcripts().entry(self.mix.clients[i]))]

    def _final(self, i, payload, now):
        self._expect(i, "entered", "the final transaction")
        self._same_session(i, struct.unpack_from("<i", payload)[0], "the final transaction")
        if payload[4:] != self.mix.unsigned:
            raise SessionFailed(f"participant {i} got a final transaction that is not the expected one")
        self._reach(i, "signed", now)
        return [(i, "dss", b"\x01" + self.mix.signed_inputs[i])]

    def _complete(self, i, payload, now):
        session_id, message = struct.unpack("<ii", payload)
        self._same_session(i, session_id, "a completion")
        if message != MSG_SUCCESS:
            raise SessionFailed(f"participant {i}'s session ended with {message_name(message)}")
        self._expect(i, "signed", "a success")
        self._reach(i, "done", now)
        return []

    def seconds(self, start, end):
        """From the first participant reaching `start` to the last one reaching `end`."""
        return self.times[end][1] - self.times[start][0]


def run_session(link, mix, pro_tx_hash, timeout=SESSION_TIMEOUT, clock=time.monotonic):
    """Drive one session over `link` until every participant has its success; returns the Session.

    A `link` can serve one session after another: a connection delivers in order, and a masternode sends each
    participant its ready queue and its statuses before its completion, so a finished session leaves nothing unread.
    One that comes later is the node's fault and is not filtered out.
    """
    s = Session(mix, pro_tx_hash)
    deadline = clock() + timeout
    for out in s.start(clock()):
        link.send(*out)
    while not s.done:
        left = deadline - clock()
        if left <= 0:
            raise SessionFailed(f"no completion after {timeout} s: participants are {', '.join(s.steps)}")
        for i, cmd, payload in link.receive(left):
            for out in s.on_message(i, cmd, payload, clock()):
                link.send(*out)
    return s


# ---- the participants' connections


class Link:
    """`count` connected P2P clients of the node on `port`. Answers pings and fetches announced queues itself."""

    def __init__(self, port, count, timeout=60):
        h = transcripts()
        self.take_frames, self.inventory, self.reader = h.p2a.take_frames, h.inventory, h.Reader
        self.peers, self.selector = [], selectors.DefaultSelector()
        try:
            for n in range(count):
                sock = socket.create_connection(("127.0.0.1", port), timeout=timeout)
                sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
                self.peers.append(h.p2a.Peer(n, sock))
                self.selector.register(sock, selectors.EVENT_READ, n)
                self._handshake(n, h, timeout)
        except BaseException:
            self.close()
            raise

    def _handshake(self, n, h, timeout):
        version = bytearray(h.p2b.version_payload(n, h.p2a.FULL))
        version[12:20] = struct.pack("<q", int(time.time()))  # the harness's own is its simulated time
        self.send(n, "version", bytes(version))
        self._wait(n, "verack", None, timeout)
        self.send(n, "verack", b"")
        self.send(n, "senddsq", b"\x01")
        self.send(n, "ping", self.peers[n].sync_pong)
        self._wait(n, "pong", self.peers[n].sync_pong, timeout)

    def _wait(self, n, cmd, payload, timeout):
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            for i, got, body in self.receive(deadline - time.monotonic()):
                if got == "closed":
                    raise RuntimeError(f"the node closed participant {i}'s connection in the handshake")
                if (i, got) == (n, cmd) and payload in (None, body):
                    return
        raise TimeoutError(f"participant {n}: no {cmd} in {timeout} s")

    def send(self, i, cmd, payload):
        self.peers[i].send(cmd, payload)

    def receive(self, timeout):
        """The next messages, as (participant, command, payload), without waiting for more; [] after `timeout`."""
        out = []
        for key, _ in self.selector.select(max(timeout, 0)):
            peer = self.peers[key.data]
            try:
                chunk = peer.sock.recv(1 << 20)
            except (ConnectionResetError, BrokenPipeError):
                chunk = b""
            if not chunk:
                self.selector.unregister(peer.sock)
                out.append((peer.n, "closed", None))
                continue
            messages, peer.buf = self.take_frames(peer.buf + chunk, peer.magic)
            for cmd, payload in messages:
                if cmd == "ping":
                    peer.send("pong", payload)
                elif cmd == "inv":
                    queues = self._announced_queues(payload)
                    if queues:
                        peer.send("getdata", self.inventory(MSG_DSQ, queues))
                else:
                    out.append((peer.n, cmd, payload))
        return out

    def _announced_queues(self, payload):
        r = self.reader(payload)
        items = [(int.from_bytes(r.take(4), "little"), r.take(32)) for _ in range(r.count())]
        return [h for kind, h in items if kind == MSG_DSQ]

    def close(self):
        self.selector.close()
        for p in self.peers:
            p.sock.close()

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        self.close()


# ---- the network


@dataclass
class Network:
    controller: Node
    node: Node  # under test
    wallet: object  # the controller's wallet RPC
    metadata: dict = field(repr=False)  # network.json, with the operator keys

    @property
    def masternode(self):
        return self.metadata["masternodes"][MASTERNODE]

    def mine(self, count):
        self.wallet.generatetoaddress(count, self.wallet.getnewaddress())
        self.wait_synced()

    def wait_synced(self):
        def same_tip():
            return self.node.rpc.getbestblockhash() == self.controller.rpc.getbestblockhash()

        wait_for(same_tip, "the node under test to reach the controller's tip")


def wait_for(fn, what, timeout=600, poll=0.1):
    deadline = time.monotonic() + timeout
    while not fn():
        if time.monotonic() > deadline:
            raise TimeoutError(f"timed out after {timeout} s waiting for {what}")
        time.sleep(poll)


def cache_path(*parts):
    """contrib/setup-dashd.py's cache."""
    return os.path.join(os.environ.get("CACHE_DIR") or os.path.expanduser("~/.rust-dashcore-test"), *parts)


def controller_impl():
    daemon = os.environ.get("NODE_BENCH_MN_DASHD") or cache_path(f"dashcore-{CONTROLLER_VERSION[1:]}", "bin", "dashd")
    impl = DashdImpl(daemon)
    if not os.path.exists(daemon) or CONTROLLER_VERSION not in impl.version():
        raise SystemExit(f"the masternode network needs dashd {CONTROLLER_VERSION} at {daemon} (NODE_BENCH_MN_DASHD): "
                         f"run DASHVERSION={CONTROLLER_VERSION[1:]} python3 contrib/setup-dashd.py")
    return impl


def image_dir():
    image = os.environ.get("NODE_BENCH_MN_IMAGE") or cache_path(*IMAGE.split("/"))
    if not os.path.exists(os.path.join(image, "network.json")):
        raise SystemExit(f"no masternode network image at {image} (NODE_BENCH_MN_IMAGE): run contrib/setup-dashd.py")
    return image


def finish_mnsync(rpc, what):
    """Wait until the node finished its masternode sync, moving it on when it waits for a peer that has nothing."""
    def synced():
        if rpc.mnsync("status")["IsSynced"]:
            return True
        rpc.mnsync("next")
        return False

    wait_for(synced, f"{what}'s masternode sync", poll=1)


@contextlib.contextmanager
def network(ctx, **node_config):
    """The image's controller and, as its masternode 0, the node under test: synced, registered and READY."""
    impl, image = controller_impl(), image_dir()
    with open(os.path.join(image, "network.json")) as f:
        metadata = json.load(f)
    ctx.result.doc["params"]["controller"] = impl.describe()
    args = list(metadata["dashd_extra_args"]) + REGTEST_EXTRA
    datadir = os.path.join(ctx.run_dir, "controller-datadir")
    clone_datadir(os.path.join(image, metadata["controller"]["datadir"]), datadir)
    wallet = metadata["controller"]["wallet"]
    ccfg = NodeConfig(chain="regtest", datadir=datadir, listen=True, connect=["0"], txindex=True, wallet=True,
                      dbcache_mib=300, extra=args + [f"-wallet={wallet}", "-fallbackfee=0.00001",
                                                     f"-sporkkey={metadata['spork_private_key']}"])
    controller = Node(impl, ccfg, cpu_slice=ctx.aux_slice,
                      stdout_path=os.path.join(ctx.run_dir, "controller-stdout.log"))
    cfg = NodeConfig(chain="regtest", datadir=os.path.join(ctx.run_dir, "datadir"), listen=True,
                     connect=[f"127.0.0.1:{ccfg.p2pport}"], txindex=True, blockfilterindex=True, **node_config)
    cfg.extra = args + [f"-externalip=127.0.0.1:{cfg.p2pport}",
                        f"-masternodeblsprivkey={metadata['masternodes'][MASTERNODE]['bls_private_key']}"]
    with controller:
        controller.wait_ready(600)
        rpc = controller.new_rpc(wallet=wallet)
        # The image's tip is old: a block of now takes the controller, and then the node, out of IBD.
        rpc.generatetoaddress(1, rpc.getnewaddress())
        with Node(ctx.impl, cfg, cpu_slice=ctx.node_slice) as node:
            node.wait_ready(600)
            common.verify_effective(ctx, node)
            net = Network(controller, node, rpc, metadata)
            net.wait_synced()
            mn = net.masternode
            rpc.protx("update_service", mn["pro_tx_hash"], f"127.0.0.1:{cfg.p2pport}", mn["bls_private_key"])
            net.mine(1)
            finish_mnsync(controller.rpc, "the controller")
            finish_mnsync(node.rpc, "the node under test")
            wait_for(lambda: node.rpc.masternode("status").get("state") == "READY", "the masternode to be READY")
            if node.rpc.getblockchaininfo()["initialblockdownload"]:
                raise RuntimeError("the node under test is still in initial block download")
            yield net


def leave_dkg(net):
    """Mine to the last blocks of the DKG interval, where no quorum session of the image's parameters runs."""
    interval = net.metadata["dkg_interval"]
    left = interval - 2 - net.controller.rpc.getblockcount() % interval
    if left > 0:
        net.mine(left)
