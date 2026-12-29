#!/usr/bin/env python3
# Copyright (c) 2026 The Dash Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""dashj's light client and wallet with node 1 as its only peer.

DashjClient.java runs dashj as Dash Wallet for Android does. After every step its chain, masternode
list, quorums and transactions must be those of node 0, a dashd. What it saw goes to --summary, to
compare a run on rdashd with a run on dashd.
"""

from decimal import Decimal
from itertools import groupby
import json
from pathlib import Path
import subprocess
import time

from test_framework.authproxy import JSONRPCException
from test_framework.messages import COIN
from test_framework.test_framework import DashTestFramework
from test_framework.util import assert_equal, force_finish_mnsync, p2p_port

SPORK_OFF = 4070908800
ROTATED = 103
QUORUM_TYPES = (100, ROTATED, 104, 106)


class Client:
    def __init__(self, options, directory, clock):
        directory.mkdir(exist_ok=True)
        self.log = open(directory / "client.log", "a", encoding="utf-8")
        logging = directory / "logging.properties"
        logging.write_text("handlers=java.util.logging.ConsoleHandler\n"
                           "java.util.logging.ConsoleHandler.formatter=java.util.logging.SimpleFormatter\n"
                           "java.util.logging.SimpleFormatter.format=%1$tT.%1$tL %4$s %2$s: %5$s%6$s%n\n"
                           ".level=INFO\n", encoding="utf-8")
        self.process = subprocess.Popen(
            ["java", "-Xmx512m", f"-Djava.library.path={options.dashj_lib}",
             f"-Djava.util.logging.config.file={logging}", "-cp", options.dashj_classpath, "DashjClient",
             str(directory), str(p2p_port(1)), str(clock), "1", "100"],
            cwd=directory, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=self.log, text=True)

    def __call__(self, command, **args):
        self.process.stdin.write(json.dumps({"command": command, **args}) + "\n")
        self.process.stdin.flush()
        line = self.process.stdout.readline()
        assert line, f"the client ended: {self.log.name}"
        answer = json.loads(line)
        assert "error" not in answer, answer
        return answer

    def stop(self):
        self("stop")
        assert_equal(self.process.wait(timeout=30), 0)
        self.log.close()


class DashjLightClientTest(DashTestFramework):
    def add_options(self, parser):
        self.add_wallet_options(parser)
        parser.add_argument("--dashj-classpath", required=True)
        parser.add_argument("--dashj-lib", required=True, help="the directory with libdashjbls.so")
        parser.add_argument("--summary", required=True)

    def set_test_params(self):
        # Node 0 mines, node 1 is the client's peer, node 2 has the other wallet, the other five are
        # masternodes. They start from a copy of node 0's data, so that node is always dashd.
        self.set_dash_test_params(8, 5, extra_args=[["-deprecatedrpc=service"]] * 8)
        self.supports_cli = False
        self.client = None
        self.chainlock = None
        self.mined = 0
        self.names = {}
        self.summary = []

    def bump_mocktime(self, *args, **kwargs):
        super().bump_mocktime(*args, **kwargs)
        if self.client:
            self.client("clock", time=self.mocktime)

    def wait_for_instantlock(self, *txids, nodes=None):
        """Core's waits for equal mempools first, but a node can keep a transaction of the set-up that
        others have in a block."""
        def locked():
            self.bump_mocktime(3)  # Nodes announce transactions on a timer.
            try:
                return all(node.getrawtransaction(txid, True)["instantlock"] for txid in txids for node in nodes or self.nodes)
            except JSONRPCException:
                return False
        self.bump_mocktime(30)
        self.wait_until(locked, timeout=60, sleep=1)

    def expected(self, state):
        """The client's state as node 0 gives it, so that a fault of the peer cannot hide in both."""
        node = self.nodes[0]
        tip_height = node.getblockcount()
        tip = {"height": tip_height, "hash": node.getbestblockhash()}
        # dashj asks for the list of 8 blocks below the tip, or two more right after a reorg.
        list_height = max(state["masternodes"]["height"], tip_height - 10)
        diff = node.protx("diff", 1, list_height)
        fields = ("proRegTxHash", "confirmedHash", "service", "pubKeyOperator", "votingAddress", "nVersion", "nType", "isValid")
        transactions = {}
        for txid in state["transactions"]:
            tx = node.getrawtransaction(txid, True)
            height = tx.get("height", -1)
            transactions[txid] = {"locked": height > 0 or tx["instantlock_internal"], "height": height}
        return {
            "peers": 1,
            "blocks": tip,
            "headers": tip,
            "masternodes": {
                "height": list_height, "hash": node.getblockhash(list_height), "root": diff["merkleRootMNList"],
                "list": sorted(({k: mn[k] for k in fields} for mn in diff["mnList"]), key=lambda mn: mn["proRegTxHash"]),
            },
            "quorums": {str(typ): sorted((q["quorumHash"], q["quorumIndex"], q["quorumPublicKey"])
                                         for q in diff["newQuorums"] if q["llmqType"] == typ) for typ in QUORUM_TYPES},
            "chainlock": self.chainlock,
            "chainlock kept": True,
            "transactions": transactions,
        }

    def seen(self, state, started):
        """The same from the client's side."""
        # What comes before the blocks and quorums that it needs, dashj drops or cannot check. So a
        # ChainLock counts when it was received, and after a start an InstantSend lock does too. It
        # also drops the first ChainLock that it gets, so one is asked for from the second block on.
        kept = state.get("chainlock")
        lock = "lockReceived" if started else "instantLocked"
        return {
            "peers": state["peers"],
            "blocks": state["blocks"],
            "headers": state["headers"],
            "masternodes": {**state["masternodes"], "list": sorted(state["masternodes"]["list"], key=lambda mn: mn["proRegTxHash"])},
            "quorums": {typ: sorted((q["quorumHash"], q["quorumIndex"], q["quorumPublicKey"]) for q in quorums["list"])
                        for typ, quorums in state["quorums"].items()},
            "chainlock": state["chainlockReceived"],
            "chainlock kept": self.mined < 2 or kept is not None and kept["hash"] == self.nodes[0].getblockhash(kept["height"]),
            # A lock is not sent any more once the transaction is mined, so a client may not have it.
            "transactions": {txid: {"locked": "height" in tx or tx[lock], "height": tx.get("height", -1)}
                             for txid, tx in state["transactions"].items()},
        }

    def same(self, name, started=False, late=False):
        """Wait until the client has the wallet's transactions and agrees with node 0, then note its state."""
        def differences():
            self.bump_mocktime(1)  # A node announces things on a timer.
            self.state = self.client("state")
            seen, expected = self.seen(self.state, started), self.expected(self.state)
            if not started:
                del expected["headers"]  # Only a start goes by the headers first.
            if late:
                del seen["quorums"][str(ROTATED)], expected["quorums"][str(ROTATED)]
            found = {k: (seen[k], expected[k]) for k in expected if seen[k] != expected[k]}
            if set(self.state["transactions"]) != set(self.wallet):
                found["wallet"] = (sorted(self.state["transactions"]), sorted(self.wallet))
            if self.state["balance"] != self.balance:
                found["balance"] = (self.state["balance"], self.balance)
            return found

        self.log.info(f"{name}: height {self.nodes[0].getblockcount()}")
        try:
            self.wait_until(lambda: not differences(), timeout=60, sleep=0.5)
        except AssertionError:
            text = "\n".join(f"{what}: client {seen}\n  node 0 {expected}" for what, (seen, expected) in differences().items())
            raise AssertionError(f"{name}:\n{text}")
        self.note(name)

    def note(self, name):
        state = self.state
        text = json.dumps({
            "step": name,
            "height": state["blocks"]["height"],
            "masternodes": [len(state["masternodes"]["list"]), sum(mn["isValid"] for mn in state["masternodes"]["list"])],
            "quorums": {typ: len(quorums["list"]) for typ, quorums in state["quorums"].items()},
            "chainlock": state["chainlockReceived"],
            "balance": state["balance"],
            "spendable": state["spendable"],
            "transactions": {txid: {k: tx[k] for k in ("type", "value", "height", "depth", "rejected") if k in tx}
                             for txid, tx in state["transactions"].items()},
            "events": state["events"],
        }, sort_keys=True)
        for txid, label in self.names.items():
            text = text.replace(txid, label)
        step = json.loads(text)
        # Payments made while the client was away come in any order.
        step["events"] = [event for _, run in groupby(step["events"], lambda e: e.split()[0]) for event in sorted(run)]
        self.summary.append(step)
        Path(self.options.summary).write_text(json.dumps(self.summary, indent=1, sort_keys=True) + "\n", encoding="utf-8")

    def start_client(self, name):
        self.mined = 0  # With a ChainLock, since the client's start.
        self.client = Client(self.options, Path(self.options.tmpdir) / name, self.mocktime)

    def stop_client(self):
        self.client.stop()
        self.client = None

    def pay(self, name, amount, address=None, payer=2, nodes=None):
        # With lock time 0: dashj drops a payment that comes before the block of its lock time.
        txid = self.nodes[payer].send({address or self.client("address")["address"]: amount})["txid"]
        self.names[txid] = name
        self.wait_for_instantlock(txid, nodes=nodes)
        self.wallet.append(txid)
        self.balance += amount * COIN

    def mine(self, nodes=None):
        nodes = nodes or self.nodes
        # A miner leaves out what has no lock, for ten minutes. Provider transactions get none.
        pool = {txid: self.nodes[0].getrawtransaction(txid, True)["type"] for txid in self.nodes[0].getrawmempool()}
        self.wait_for_instantlock(*(txid for txid, kind in pool.items() if kind == 0), nodes=self.nodes[:1])
        if any(pool.values()):
            self.bump_mocktime(601)
            # A ChainLock round among dashd nodes can time out; this also happens with no rdashd in the network.
            time.sleep(8)
        tip, = self.generate(self.nodes[0], 1, sync_fun=lambda: self.sync_blocks(nodes))

        def locked():
            self.bump_mocktime(1)  # A second try to sign takes some seconds of the nodes' clock.
            return all(node.getblock(tip)["chainlock"] for node in nodes)
        self.wait_until(locked, timeout=60, sleep=0.5)
        self.chainlock = self.nodes[0].getblockcount()
        self.mined += 1

    def reconnected(self):
        """Wait until the client is back. Two of dashj's threads set the sync stage then, and when the
        wrong one is last it stays at HEADERS and asks for no masternode list until it connects again."""
        def ready():
            self.bump_mocktime(1)  # It waits before each attempt.
            return self.client("state")["stage"] == "BLOCKS"
        for _ in range(5):
            if self.wait_until(ready, timeout=15, sleep=0.5, do_assert=False):
                return
            for connection in self.nodes[1].getpeerinfo():
                if "DashJ" in connection["subver"]:
                    self.nodes[1].disconnectnode(nodeid=connection["id"])
        raise AssertionError("dashj does not come back")

    def spork(self, name, value):
        self.nodes[0].sporkupdate(name, value)
        self.wait_for_sporks_same()

    def run_test(self):
        node, peer, other = self.nodes[:3]
        self.wallet, self.balance = [], 0
        self.spork("SPORK_17_QUORUM_DKG_ENABLED", 0)
        # dashj works out the members of rotated quorums right only when each of the last four cycles has
        # a quorum and a ChainLock from before the cycle, as on a live network.
        self.mine_quorum()
        for _ in range(4):
            self.mine_cycle_quorum()
        node.sendtoaddress(other.getnewaddress(), 100)
        self.mine()

        self.start_client("client")
        self.same("first sync", started=True)
        self.pay("payment 1", 10)
        self.same("payment received")
        self.mine()
        self.same("payment mined")

        sent = self.client("send", address=other.getnewaddress(), value=3 * COIN)
        self.names[sent["txid"]] = "payment 2"
        self.wait_for_instantlock(sent["txid"])
        assert_equal(other.gettransaction(sent["txid"])["amount"], Decimal(3))
        self.wallet.append(sent["txid"])
        self.balance -= 3 * COIN + sent["fee"]
        self.same("payment sent")

        changed = self.mninfo[0]
        node.sendtoaddress(changed.fundsAddr, 1)
        changed.update_registrar(node, submit=True, votingAddr=node.getnewaddress(), fundsAddr=changed.fundsAddr)
        self.mine()
        self.same("own payment mined")
        self.mine_cycle_quorum()
        self.mine()
        # Once started late in a cycle, dashj asks for each cycle's rotated quorums one cycle late.
        self.same("masternode changed, new quorums", late=True)
        self.spork("SPORK_17_QUORUM_DKG_ENABLED", SPORK_OFF)

        served = next(p["bytessent_per_msg"] for p in peer.getpeerinfo() if "DashJ" in p["subver"])
        assert {"merkleblock", "tx", "isdlock", "clsig", "mnlistdiff", "qrinfo"} <= served.keys(), served
        assert "block" not in served, served
        addresses = [self.client("address")["address"] for _ in range(2)]
        self.stop_client()
        self.pay("payment 3", 4, address=addresses[0])
        self.mine()
        self.pay("payment 4", 5, address=addresses[1])
        self.start_client("client")
        self.same("client restarted", started=True)
        self.mine()
        self.mine()
        self.same("client restarted, next blocks")

        # Without ChainLocks, or there is no reorg.
        self.spork("SPORK_19_CHAINLOCKS_ENABLED", SPORK_OFF)
        self.isolate_node(2)
        rest = [n for n in self.nodes if n != other]
        self.pay("payment 5", 1, payer=0, nodes=rest)
        self.same("payment on the short branch")
        self.generate(node, 1, sync_fun=lambda: self.sync_blocks(rest))
        self.same("payment on the short branch, mined")
        self.generate(other, 3, sync_fun=self.no_op)
        self.reconnect_isolated_node(2, 0)
        self.sync_blocks()
        self.same("reorg")
        other.sendrawtransaction(node.getrawtransaction(self.wallet[-1]))
        self.spork("SPORK_19_CHAINLOCKS_ENABLED", 0)
        self.mine()
        self.mine()
        self.same("mined again after the reorg")

        self.restart_node(1)
        force_finish_mnsync(peer)
        self.connect_nodes(1, 0)
        self.reconnected()
        self.pay("payment 6", 2)
        self.same("peer restarted")
        self.mine()
        self.same("peer restarted, next block")

        revoked = self.mninfo[1]
        node.sendtoaddress(revoked.fundsAddr, 1)
        revoked.revoke(node, submit=True, reason=1, fundsAddr=revoked.fundsAddr)
        rest = [n for n in self.nodes if n.index != revoked.nodeIdx]  # The others drop its connections.
        self.mine(rest)
        self.generate(node, 8, sync_fun=lambda: self.sync_blocks(rest))
        self.mine(rest)
        self.same("masternode revoked")
        self.stop_client()

        self.start_client("restored")
        self.same("wallet restored from its seed", started=True)
        self.stop_client()


if __name__ == "__main__":
    DashjLightClientTest().main()
