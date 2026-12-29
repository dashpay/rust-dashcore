#!/usr/bin/env python3
"""Times one masternode of a local quorum network, inside Dash Core's functional framework.

nodebench/mnnet.py starts this script with the framework and node-bench on PYTHONPATH, and RDASHD / RDASHD_NODES
selecting the binary of node NODE_UNDER_TEST. It writes `ready.json` to --exchange once the network is set up, waits
for a line on stdin, measures, and writes `result.json`. Every wall time is this process's CLOCK_MONOTONIC, every CPU
time the clock of the node's process.
"""

import contextlib
import json
import os
import random
import time
from concurrent.futures import ThreadPoolExecutor

from nodebench.rpc import Rpc, RpcError
from test_framework.messages import CInv, msg_generic, msg_getdata
from test_framework.p2p import P2PInterface
from test_framework.test_framework import DashTestFramework
from test_framework.util import get_auth_cookie, p2p_port, rpc_port

NODE_UNDER_TEST = 1  # the first masternode; node 0 mines, funds and holds the spork key
MASTERNODES = 5
THRESHOLD = 3
LLMQ_TEST = 100
LLMQ_TEST_INSTANTSEND = 104
DKG_INTERVAL = 24
PHASES = ("initialize", "contribute", "complain", "justify", "commit", "finalize")
# The types whose phases start at llmq_test's blocks (Core's llmq/params.h) and that every masternode is a member of.
# Not here: llmq_test_platform has only Evo masternodes as members, so none; llmq_test_dip0024 has four members, and its
# second quorum starts one block later.
SAME_SCHEDULE = {"llmq_test": LLMQ_TEST, "llmq_test_instantsend": LLMQ_TEST_INSTANTSEND}
STATUS_POLL = 0.01  # between the reply to a `quorum dkgstatus` call and the next call
# What `quorum dkgstatus` shows of a session in which something went wrong.
TROUBLE = ("aborted", "badMembers", "weComplain", "sentComplaint", "receivedComplaints", "sentJustification",
           "receivedJustifications")
CHAINLOCK_BLOCKS = 3  # tried before the measurement starts
SAMPLE_TIMEOUT = 60
SPORK_OFF = 4070908800
MSG_CLSIG, MSG_ISDLOCK = 29, 31
NODE_LOOP = 0.1  # the nodes' worker loops sleep this long


class TimingClient(P2PInterface):
    """Fetches announced ISDLOCKs and CLSIGs, and nothing else; records when each arrived."""

    def __init__(self):
        super().__init__()
        self.locks, self.chainlocks = {}, {}

    def on_message(self, message):
        self.received_at = time.monotonic()
        super().on_message(message)

    def on_inv(self, message):
        want = [CInv(i.type, i.hash) for i in message.inv if i.type in (MSG_CLSIG, MSG_ISDLOCK)]
        if want:
            self.send_message(msg_getdata(want))

    def on_isdlock(self, message):
        self.locks.setdefault(f"{message.txid:064x}", self.received_at)

    def on_clsig(self, message):
        self.chainlocks.setdefault(f"{message.blockHash:064x}", self.received_at)


class MasternodeTimings(DashTestFramework):
    def add_options(self, parser):
        self.add_wallet_options(parser)
        parser.add_argument("--measure", required=True, choices=("dkg", "recsig", "islock", "chainlock"))
        parser.add_argument("--reps", type=int, required=True)
        parser.add_argument("--exchange", required=True)
        parser.add_argument("--node-arg", action="append", default=[], help="an argument for every node")
        parser.add_argument("--zmq", help="address where the node under test publishes recovered signatures")

    def set_test_params(self):
        # Without it the framework stops the nodes' clock and moves it by hand.
        self.disable_mocktime = True
        self.set_dash_test_params(1 + MASTERNODES, MASTERNODES, [list(self.options.node_arg)] * (1 + MASTERNODES))
        self.set_dash_llmq_test_params(MASTERNODES, THRESHOLD)
        for args in self.extra_args:
            args += ["-llmqtestinstantsenddip0024=llmq_test_instantsend",
                     # Never active: it would add llmq_test_v17, whose size can't be set, during the run.
                     "-vbparams=testdummy:999999999999:999999999999"]
        if self.options.zmq:
            self.extra_args[NODE_UNDER_TEST].append(f"-zmqpubrawrecoveredsig={self.options.zmq}")

    # ---- the network

    def rpc(self, index):
        user, password = get_auth_cookie(self.nodes[index].datadir, self.chain)
        return Rpc(rpc_port(index), user, password, timeout=SAMPLE_TIMEOUT)

    def until(self, done, what, timeout=SAMPLE_TIMEOUT, poll=0.05):
        """The first true result of `done()`."""
        deadline = time.monotonic() + timeout
        while not (result := done()):
            if time.monotonic() > deadline:
                raise RuntimeError(f"no {what} after {timeout} s")
            if poll:
                time.sleep(poll)
        return result

    def mine_seen(self, count):
        """Mine on the controller. Returns when the node under test had the last block, its CPU time then, and the
        miner's pending reply: waiting for that one first would hide what the node does meanwhile."""
        target = self.miner.getblockcount() + count
        mined = self.pool.submit(self.mining_rpc.call, "generatetoaddress", count, self.address)
        self.until(lambda: self.node.getblockcount() >= target, f"block {target} on the node under test", poll=0)
        return time.monotonic(), self.cpu_seconds(), mined

    def mine(self, count):
        """Mine on the controller until every node has the blocks. Returns when the node under test had them."""
        seen, _, mined = self.mine_seen(count)
        tip = mined.result()[-1]
        self.until(lambda: all(r.getbestblockhash() == tip for r in self.rpcs), "common tip")
        return seen

    def cpu_seconds(self):
        # Linux's clock id of another process's CPU time, MAKE_PROCESS_CPUCLOCK(pid, CPUCLOCK_SCHED).
        return time.clock_gettime((~self.nodes[NODE_UNDER_TEST].process.pid << 3) | 2)

    def set_spork(self, name, value):
        self.nodes[0].sporkupdate(name, value)
        self.wait_for_sporks_same()

    def valid_members(self, llmq_type, quorum_hash):
        """The quorum's final commitment as the node under test has it: {proTxHash: valid}."""
        info = self.node.quorum("info", llmq_type, quorum_hash)
        return {"type": info["type"], "hash": quorum_hash,
                "members": {m["proTxHash"]: m["valid"] for m in info["members"]}}

    def signing_quorums(self, llmq_type):
        """The two quorums that sign for this type (Core's signingActiveQuorumCount)."""
        name = next(n for n, t in SAME_SCHEDULE.items() if t == llmq_type)
        return [self.valid_members(llmq_type, q) for q in self.node.quorum("list", 2)[name]]

    # ---- DKG

    def phase_done(self, status, phase, quorum_hash, types):
        """Whether the node of `quorum dkgstatus` result `status` finished `phase` in the quorums of `types`: it sent
        its message and has every member's. No member complains here, so phases 3 and 4 have no message."""
        sessions = {s["llmqType"]: s["status"] for s in status["session"]
                    if s["llmqType"] in types and s["status"].get("quorumHash") == quorum_hash}
        for name, s in sessions.items():
            if any(s[key] for key in TROUBLE):
                raise RuntimeError(f"the {name} DKG at {quorum_hash} went wrong before the end of phase {phase}: {s}")
        if len(sessions) < len(types) or any(s["phase"] != phase for s in sessions.values()):
            return False
        if phase == 1:
            connected = {q["llmqType"]: sum(c["connected"] for c in q["quorumConnections"])
                         for q in status["quorumConnections"] if q.get("quorumHash") == quorum_hash}
            return all(connected.get(t, 0) == MASTERNODES - 1 for t in types)
        if phase == 2:
            return all(s["sentContributions"] and s["receivedContributions"] == MASTERNODES for s in sessions.values())
        if phase == 5:
            return all(s["sentPrematureCommitment"] and s["receivedPrematureCommitments"] == MASTERNODES
                       for s in sessions.values())
        return phase != 6 or self.has_commitments(status, quorum_hash, types)

    @staticmethod
    def has_commitments(status, quorum_hash, types):
        have = {c["llmqType"] for c in status["minableCommitments"]
                if c["quorumHash"] == quorum_hash and int(c["quorumPublicKey"], 16)}
        return {SAME_SCHEDULE[t] for t in types} <= have

    def wait_phase(self, index, phase, quorum_hash, types):
        """Returns the number of `quorum dkgstatus` calls it took."""
        rpc, polls = self.rpcs[index], 0

        def done():
            nonlocal polls
            polls += 1
            return self.phase_done(rpc.quorum("dkgstatus"), phase, quorum_hash, types)

        try:
            self.until(done,
                       f"end of the {PHASES[phase - 1]} phase of {quorum_hash} on node {index}", poll=STATUS_POLL)
        except RuntimeError:
            self.log.error(json.dumps(rpc.quorum("dkgstatus")))
            raise
        return polls

    def dkg_round(self):
        """One DKG, each block mined as soon as every member finished the phase."""
        left = DKG_INTERVAL - self.miner.getblockcount() % DKG_INTERVAL
        if left > 1:
            self.mine(left - 1)
        phases = {}
        for number, name in enumerate(PHASES, 1):
            start, cpu, mined = self.mine_seen(1 if number == 1 else 2)
            if number == 1:
                begin, quorum_hash = start, self.node.getbestblockhash()
            polls = self.wait_phase(NODE_UNDER_TEST, number, quorum_hash, {"llmq_test"})
            phases[name] = {"wall_ms": 1000 * (time.monotonic() - start), "cpu_ms": 1000 * (self.cpu_seconds() - cpu),
                            "polls": polls}
            mined.result()
            for index in range(NODE_UNDER_TEST, len(self.rpcs)):
                self.wait_phase(index, number, quorum_hash, SAME_SCHEDULE)
        self.until(lambda: self.has_commitments(self.miner.quorum("dkgstatus"), quorum_hash, SAME_SCHEDULE),
                   "final commitments on the miner", poll=STATUS_POLL)
        end = self.mine(1)
        return {"quorum": self.valid_members(LLMQ_TEST, quorum_hash), "round_s": end - begin, "phases": phases}

    # ---- the measurements

    def pause(self):
        """A random part of the nodes' loop period, so that samples don't start in step with the previous one's end."""
        time.sleep(self.random.uniform(0, NODE_LOOP))

    def poll_cpu_ms(self, polls):
        """CPU time of one `quorum dkgstatus` call: that of a span with `polls` calls less that of one without."""
        start, cpu = time.monotonic(), self.cpu_seconds()
        for _ in range(polls):
            self.node.quorum("dkgstatus")
            time.sleep(STATUS_POLL)
        span, busy = time.monotonic() - start, self.cpu_seconds() - cpu
        cpu = self.cpu_seconds()
        time.sleep(span)
        return 1000 * (busy - (self.cpu_seconds() - cpu)) / polls

    def measure_dkg(self):
        poll_cpu = self.poll_cpu_ms(200)
        rounds = []
        for n in range(self.options.reps):
            rounds.append(self.dkg_round())
            self.log.info(f"DKG {n + 1}/{self.options.reps}: {rounds[-1]['round_s']:.2f} s")
        return {"samples": rounds, "quorums": [r["quorum"] for r in rounds], "status_poll_cpu_ms": poll_cpu}

    def sign_everywhere(self, request_id, msg_hash):
        """`quorum sign` on every masternode, the node under test first, without waiting for one reply before the
        next request. Returns when the first request was sent."""
        body = json.dumps({"jsonrpc": "1.0", "id": 1, "method": "quorum",
                           "params": ["sign", LLMQ_TEST, request_id, msg_hash]})
        start = time.monotonic()
        for rpc in self.rpcs[NODE_UNDER_TEST:]:
            rpc.conn.request("POST", rpc.path, body, rpc.headers)
        return start

    def signed(self):
        for index, rpc in enumerate(self.rpcs[NODE_UNDER_TEST:], NODE_UNDER_TEST):
            reply = json.loads(rpc.conn.getresponse().read())
            if reply["result"] is not True:
                raise RuntimeError(f"node {index} did not sign: {reply}")

    def recovered_at(self, quorums, request_id, msg_hash):
        """When the node's ZMQ notice of this recovered signature came."""
        deadline = time.monotonic() + SAMPLE_TIMEOUT
        while (left := deadline - time.monotonic()) > 0:
            if not self.notices.poll(1000 * left):
                break
            now = time.monotonic()
            _topic, sig, _sequence = self.notices.recv_multipart()
            quorum_hash, got_id, got_hash = (sig[1 + 32 * i:33 + 32 * i][::-1].hex() for i in range(3))
            if (sig[0], got_id, got_hash) == (LLMQ_TEST, request_id, msg_hash):
                if quorum_hash not in quorums:
                    raise RuntimeError(f"signature of quorum {quorum_hash}, not of {quorums}")
                return now
        raise RuntimeError(f"no recovered signature for request {request_id} after {SAMPLE_TIMEOUT} s")

    def measure_recsig(self):
        quorums = self.signing_quorums(LLMQ_TEST)
        hashes = [q["hash"] for q in quorums]

        def sample():
            request_id, msg_hash = (self.random.randbytes(32).hex() for _ in range(2))
            start = self.sign_everywhere(request_id, msg_hash)
            end = self.recovered_at(hashes, request_id, msg_hash)
            self.signed()
            if not self.node.quorum("hasrecsig", LLMQ_TEST, request_id, msg_hash):
                raise RuntimeError(f"the node announced a signature for {request_id} but doesn't have it")
            return 1000 * (end - start)

        return {"samples": self.repeat(sample), "quorums": quorums}

    def measure_islock(self):
        quorums = self.signing_quorums(LLMQ_TEST_INSTANTSEND)
        transactions = iter(self.transactions)

        def sample():
            txid, raw = next(transactions)
            message = msg_generic(b"tx", raw)
            start = time.monotonic()
            self.client.send_message(message)
            end = self.until(lambda: self.client.locks.get(txid), f"isdlock for {txid}", poll=0.005)
            return 1000 * (end - start)

        return {"samples": self.repeat(sample), "quorums": quorums}

    def measure_chainlock(self):
        quorums = self.signing_quorums(LLMQ_TEST)

        def sample():
            block = self.miner.generateblock(self.address, [], False)
            tip = block["hash"]
            message = msg_generic(b"block", bytes.fromhex(block["hex"]))
            start = time.monotonic()
            self.client.send_message(message)
            end = self.until(lambda: self.client.chainlocks.get(tip), f"clsig for {tip}", poll=0.005)
            self.wait_chainlock(tip, "ChainLock on every node")
            return 1000 * (end - start)

        return {"samples": self.repeat(sample), "quorums": quorums}

    def wait_chainlock(self, tip, what):
        """Waits until every node has `tip` as its ChainLocked tip."""
        try:
            self.until(lambda: all(self.chainlocked(r, tip) for r in self.rpcs), what)
        except RuntimeError:
            for index, rpc in enumerate(self.rpcs):
                with contextlib.suppress(RpcError):
                    self.log.error(f"node {index}: tip {rpc.getbestblockhash()}, {rpc.getbestchainlock()}")
            raise

    @staticmethod
    def chainlocked(rpc, block_hash):
        return rpc.getbestblockhash() == block_hash and rpc.getblock(block_hash)["chainlock"]

    def repeat(self, sample):
        samples = []
        for n in range(self.options.reps):
            self.pause()
            samples.append(sample())
            self.log.debug(f"sample {n + 1}/{self.options.reps}: {samples[-1]:.1f} ms")
        return samples

    # ---- preparation

    def chainlock_tip(self):
        """Waits for a ChainLocked tip. A node signs each height once, so on a loaded host the tip can stay without
        one; the next block's ChainLock covers it."""
        for left in reversed(range(CHAINLOCK_BLOCKS)):
            try:
                return self.wait_chainlock(self.miner.getbestblockhash(), "ChainLock of the tip")
            except RuntimeError:
                if not left:
                    raise
            self.log.warning("no ChainLock of the tip: mining one more block")
            self.mine(1)

    def prepare_transactions(self, count):
        """`count` independent signed transactions, each spending its own ChainLocked output of the controller."""
        wallet = self.nodes[0]
        funding = wallet.sendmany("", {wallet.getnewaddress(): 0.001 for _ in range(count)})
        self.until(lambda: self.miner.getrawtransaction(funding, 1).get("instantlock"), "lock of the funding")
        self.mine(1)
        self.chainlock_tip()
        out = []
        for output in self.miner.getrawtransaction(funding, 1)["vout"]:
            if round(output["value"] * 10**8) != 100_000:
                continue  # the change
            raw = wallet.createrawtransaction([{"txid": funding, "vout": output["n"]}], {self.address: 0.0009})
            signed = wallet.signrawtransactionwithwallet(raw)
            assert signed["complete"]
            out.append((wallet.decoderawtransaction(signed["hex"])["txid"], bytes.fromhex(signed["hex"])))
        assert len(out) == count
        return out

    def exchange(self, name, content):
        path = os.path.join(self.options.exchange, name)
        with open(path + ".tmp", "w", encoding="utf8") as f:
            json.dump(content, f)
        os.replace(path + ".tmp", path)

    def run_test(self):
        self.random = random.Random(17)
        self.pool = ThreadPoolExecutor(max_workers=1)
        self.rpcs = [self.rpc(i) for i in range(len(self.nodes))]
        self.miner, self.node = self.rpcs[0], self.rpcs[NODE_UNDER_TEST]
        self.mining_rpc = self.rpc(0)
        self.address = self.nodes[0].getnewaddress()
        measure = self.options.measure
        if self.options.zmq:
            import zmq

            self.notices = zmq.Context.instance().socket(zmq.SUB)
            self.notices.setsockopt(zmq.LINGER, 0)
            self.notices.subscribe("rawrecoveredsig")
            self.notices.connect(self.options.zmq)
        self.set_spork("SPORK_21_QUORUM_ALL_CONNECTED", 0)
        self.set_spork("SPORK_17_QUORUM_DKG_ENABLED", 0)
        # The first DKG also waits for the masternodes' connections. Two quorums of a type are active for signing.
        for _ in range(1 if measure == "dkg" else 2):
            self.dkg_round()
        if measure != "dkg":
            # No DKG runs beside the samples, and the quorums stay the same.
            self.set_spork("SPORK_17_QUORUM_DKG_ENABLED", SPORK_OFF)
            self.mine(DKG_INTERVAL)
            self.chainlock_tip()
        if measure in ("islock", "chainlock"):
            self.client = self.nodes[NODE_UNDER_TEST].add_p2p_connection(TimingClient())
        if measure == "islock":
            self.transactions = self.prepare_transactions(self.options.reps)
        node = self.nodes[NODE_UNDER_TEST]
        user, password = get_auth_cookie(node.datadir, self.chain)
        self.exchange("ready.json", {"datadir": node.datadir, "rpcport": rpc_port(NODE_UNDER_TEST), "rpcuser": user,
                                     "rpcpassword": password, "p2pport": p2p_port(NODE_UNDER_TEST),
                                     "pid": node.process.pid, "mocktime": self.mocktime})
        if not input():
            raise RuntimeError("the harness did not start the measurement")
        result = getattr(self, f"measure_{measure}")()
        self.exchange("result.json", {"measure": measure, "node": self.mninfo[0].proTxHash, **result})


if __name__ == "__main__":
    MasternodeTimings().main()
