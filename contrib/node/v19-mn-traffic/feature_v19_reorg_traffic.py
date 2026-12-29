#!/usr/bin/env python3
# Copyright (c) 2026 The Dash Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""Masternode traffic on both sides of V19, and across reorgs over it.

V19 changes the form of every BLS signature. Quorums form and sign below V19, one DKG runs across
the switch, and the quorums sign above it. Then every node goes back below V19, does the same on a
second branch, and returns to the first branch.
"""

import copy
import hashlib
import re

from test_framework.messages import CRecoveredSig, msg_qsigrec
from test_framework.p2p import P2PInterface
from test_framework.test_framework import DashTestFramework
from test_framework.util import assert_equal, softfork_active

# V19 falls into the DKG that starts here, once its contributions are in.
SWITCH_BASE = 288
V19 = SWITCH_BASE + 6
QUORUM = 100
ROTATED = 103
PLATFORM = 106
MEMBERS = {QUORUM: 3, ROTATED: 4, PLATFORM: 3}
SPORK_OFF = 4070908800


class V19ReorgTrafficTest(DashTestFramework):
    def add_options(self, parser):
        self.add_wallet_options(parser)

    def set_test_params(self):
        args = ["-deprecatedrpc=legacy_mn", f"-testactivationheight=v19@{V19}"]
        # Node 0 mines, nodes 1 and 2 only follow, the other four are masternodes.
        self.set_dash_test_params(7, 4, extra_args=[args] * 7)
        self.supports_cli = False
        self.round = 0

    def height(self):
        return self.nodes[0].getblockcount()

    def spork(self, name, value):
        self.nodes[0].sporkupdate(name, value)
        self.wait_for_sporks_same()

    def on_all(self, what, call):
        """Every node, or every masternode, gives the same answer."""
        answers = [call(node) for node in self.nodes]
        for index, answer in enumerate(answers):
            assert_equal((what, index, answer), (what, index, answers[0]))
        return answers[0]

    @staticmethod
    def quorum_info(node, typ, quorum):
        """`quorum info` without the key shares, which only the members have."""
        info = node.quorum("info", typ, quorum)
        for member in info["members"]:
            member.pop("pubKeyShare", None)
        return info

    def agree(self):
        self.sync_blocks()
        self.on_all("tip", lambda n: n.getbestblockhash())
        self.on_all("v19", lambda n: softfork_active(n, "v19"))
        quorums = self.on_all("quorum list", lambda n: n.quorum("list"))
        for name, typ in (("llmq_test", QUORUM), ("llmq_test_dip0024", ROTATED), ("llmq_test_platform", PLATFORM)):
            for q in quorums[name]:
                self.on_all("quorum info", lambda n: self.quorum_info(n, typ, q))
        self.on_all("masternodes", lambda n: [{k: mn[k] for k in ("proTxHash", "state")} for mn in n.protx("list", "registered", True)])
        return quorums["llmq_test"]

    def recover(self, typ, quorum, name):
        """A recovered signature of `quorum`; all members sign the same message."""
        self.round += 1
        request, message = (hashlib.sha256(f"{part} {name} {self.round}".encode()).hexdigest() for part in ("id", "msg"))
        for mn in self.mninfo:
            mn.get_node(self).quorum("sign", typ, request, message, quorum)
        self.wait_for_recovered_sig(request, message, typ, 30)
        sigs = [mn.get_node(self).quorum("getrecsig", typ, request, message) for mn in self.mninfo]
        for sig in sigs:
            assert_equal(sig, sigs[0])
        assert_equal(sigs[0]["quorumHash"], quorum)
        assert self.on_all("verify", lambda n: n.quorum("verify", typ, request, message, sigs[0]["sig"], quorum))
        return sigs[0]

    def sign_all(self, name, quorums, chainlock, mine=True):
        basic = softfork_active(self.nodes[0], "v19")
        self.log.info(f"{name}: height {self.height()}, {'basic' if basic else 'legacy'}, {len(quorums)} quorums")
        sigs = []
        # With SPORK_21 every member sends its share to every other; without it, shares go in sessions.
        for all_connected in (0, SPORK_OFF):
            self.spork("SPORK_21_QUORUM_ALL_CONNECTED", all_connected)
            for quorum in quorums:
                sigs.append(self.recover(QUORUM, quorum, name)["sig"])

        txid = self.nodes[0].sendtoaddress(self.nodes[0].getnewaddress(), 1)
        self.wait_for_instantlock(txid)
        lock, = self.on_all("islock", lambda n: n.getislocks([txid]))
        sigs.append(lock["signature"])

        if mine:
            tip, = self.generate(self.nodes[0], 1, sync_fun=self.sync_blocks)
        if chainlock:
            self.wait_for_chainlocked_block_all_nodes(tip)
            best = self.on_all("chainlock", lambda n: n.getbestchainlock())
            assert_equal(best["blockhash"], tip)
            sigs.append(best["signature"])
        tops = [f"{int(sig[:2], 16) >> 5:03b}" for sig in sigs]
        self.log.info(f"{name}: {len(sigs)} signatures, top bits {tops}")
        # The basic form starts with 1 and has the sign of y in the third bit. The legacy form has the
        # sign in the first bit and never sets the other two.
        assert all(top in (("100", "101") if basic else ("000", "100")) for top in tops), tops

    def keep(self, name, quorum):
        """An InstantSend lock and a recovered signature that only the masternodes have. Returns the
        locked transaction and both messages, each with a call that says whether a node has taken it."""
        node0 = self.nodes[0]
        tx = self.create_raw_tx(node0, node0, 1, 1, 100)
        node0.lockunspent(False, [{"txid": i["txid"], "vout": i["vout"]} for i in tx["vin"]])
        lock = self.create_isdlock(tx["hex"])

        recovered = self.recover(QUORUM, quorum, name)
        sig = CRecoveredSig()
        sig.llmqType = QUORUM
        sig.quorumHash, sig.id, sig.msgHash = (int(recovered[k], 16) for k in ("quorumHash", "id", "msgHash"))
        sig.sig = bytes.fromhex(recovered["sig"])

        def announced(node, peer):
            """A node announces a lock once it has taken it, even if it lacks the transaction."""
            back = peer.last_message.get("isdlock")
            return back is not None and back.serialize() == lock.serialize()

        return tx["hex"], [(lock, announced),
                           (msg_qsigrec(sig), lambda node, _: node.quorum("hasrecsig", QUORUM, recovered["id"], recovered["msgHash"]))]

    def give(self, name, kept, taken):
        """Peers send the kept messages to nodes 1 and 2, which both take or both refuse each one, with
        the same penalty. `taken` says which."""
        nodes = self.nodes[1:3]
        for (message, has), expected in zip(kept, taken):
            peers = [node.add_p2p_connection(P2PInterface()) for node in nodes]
            assert not any(has(node, peer) for node, peer in zip(nodes, peers))
            verdicts = [self.verdict(node, peer, message, lambda: has(node, peer)) for node, peer in zip(nodes, peers)]
            for node in nodes:
                node.disconnect_p2ps()
            self.log.info(f"{name}: {message.msgtype.decode()} {verdicts}")
            assert_equal(*verdicts)
            assert_equal(verdicts[0] == "taken", expected)

    def verdict(self, node, peer, message, has):
        if has():
            return "taken"  # The node before it took the message and relayed it.
        with open(node.debug_log_path, encoding="utf-8", errors="replace") as log:
            log.seek(0, 2)
            number, = (p["id"] for p in node.getpeerinfo() if p["subver"] == peer.strSubVer)
            text = ""

            def logged(pattern):
                nonlocal text
                text += log.read()
                return re.search(pattern, text)

            peer.send_message(message)
            if message.msgtype == b"qsigrec":
                self.wait_until(lambda: has() or logged(rf"Misbehaving: peer={number} .*\n"))
            else:
                self.wait_until(lambda: has() or logged(rf"verification failed, peer={number}\n"))
                if not has():
                    # A lock may be refused without a penalty. The same thread refuses this one after it.
                    last = copy.copy(message)
                    last.txid ^= 1
                    peer.send_message(last)
                    end = rf"txid={last.txid:064x}, .*: verification failed, peer={number}\n"
                    self.wait_until(lambda: logged(end))
                    text = text[:re.search(end, text).start()]
        return "taken" if has() else re.findall(rf"Misbehaving: peer={number} (.*)", text)

    def run_test(self):
        for node in self.nodes:
            assert_equal(node.getdeploymentinfo()["deployments"]["v19"], {"type": "buried", "active": False, "height": V19})
        self.spork("SPORK_17_QUORUM_DKG_ENABLED", 0)
        self.mine_cycle_quorum()
        self.mine_quorum()
        self.sign_all("below", self.agree(), chainlock=True)
        shared = self.nodes[0].quorum("list")["llmq_test"][0]
        below_tx, below = self.keep("below", shared)
        fork = self.height()
        self.log.info(f"The branches fork at {fork}")

        # Without ChainLocks, so that the nodes may leave this branch.
        self.spork("SPORK_19_CHAINLOCKS_ENABLED", SPORK_OFF)
        self.move_to(SWITCH_BASE - 1)
        self.dkg_across("first branch")
        self.sign_all("first branch, above", self.agree(), chainlock=False)
        self.give("signed below, given above", below, (False, False))
        _, above = self.keep("above", shared)
        self.move_to(SWITCH_BASE + 47)
        self.mine_quorum()
        self.sign_all("first branch, above, new quorum", self.agree(), chainlock=False)
        first = self.nodes[0].getblockhash(fork + 1)
        first_tip = self.nodes[0].getbestblockhash()

        self.log.info("Every node goes back below V19")
        for node in self.nodes:
            node.invalidateblock(first)
        assert_equal(self.on_all("height", lambda n: n.getblockcount()), fork)
        self.spork("SPORK_19_CHAINLOCKS_ENABLED", 0)
        self.sign_all("back below", self.agree(), chainlock=True)
        self.give("signed above, given below", above, (False, False))
        self.give("signed below, given below", below, (True, True))
        self.wait_for_instantlock(self.nodes[0].sendrawtransaction(below_tx))
        self.mine_quorum()
        self.sign_all("second branch, below, new quorum", self.agree(), chainlock=True)
        self.dkg_across("second branch")
        self.sign_all("second branch, above", self.agree(), chainlock=True)
        # The lock's cycle block is on the first branch, so another quorum is asked for here.
        self.give("signed above, given above", above, (False, True))
        self.mine_quorum()
        self.sign_all("second branch, above, new quorum", self.agree(), chainlock=True)
        assert first != self.nodes[0].getblockhash(fork + 1)

        self.log.info("Every node returns to the first branch, down and up over V19 in one step")
        self.spork("SPORK_19_CHAINLOCKS_ENABLED", SPORK_OFF)
        for node in self.nodes:
            node.reconsiderblock(first)
        self.wait_until(lambda: all(n.getbestblockhash() == first_tip for n in self.nodes))
        # No block here: a new one would carry the ChainLock of the second branch.
        self.sign_all("first branch again", self.agree(), chainlock=False, mine=False)
        # The masternodes read back key shares that they stored on both sides of V19.
        self.restart_masternodes()
        self.sign_all("after a restart", self.agree(), chainlock=False, mine=False)

    def move_to(self, height):
        """Mine up to `height` with DKGs off: blocks this fast would leave them half done."""
        self.spork("SPORK_17_QUORUM_DKG_ENABLED", SPORK_OFF)
        self.move_blocks(self.nodes, height - self.height())
        self.spork("SPORK_17_QUORUM_DKG_ENABLED", 0)

    def sessions(self):
        """Each masternode's running DKG sessions, with their age in blocks."""
        height = self.height()
        for mn in self.mninfo:
            for session in mn.get_node(self).quorum("dkgstatus")["session"]:
                status = session["status"]
                if status and 0 <= (age := height - status["quorumHeight"]) < 12 \
                        and status["quorumHash"] == self.nodes[0].getblockhash(status["quorumHeight"]):
                    yield status, age

    def phase_done(self):
        """Every session has reached the phase of its age and sent and received what belongs to it."""
        for status, age in self.sessions():
            members = MEMBERS[status["llmqType"]]
            across = status["quorumHeight"] < V19 - 1 <= status["quorumHeight"] + 9
            if status["phase"] != min(age // 2 + 1, 6) \
                    or age >= 2 and status["receivedContributions"] != members \
                    or age >= 8 and not status["sentPrematureCommitment"] \
                    or age >= 8 and not across and status["receivedPrematureCommitments"] != members:
                return False
        return True

    def move_blocks(self, nodes, num_blocks):
        """The framework waits for the DKG of llmq_test only. Wait for those of the other types too, or
        the next blocks end their phase while messages are still on the way."""
        self.wait_until(self.phase_done)
        super().move_blocks(nodes, num_blocks)

    def dkg_across(self, name):
        """The DKGs of every type that V19 falls into. Contributions go out in the old form. Members
        sign their commitments in the form of the DKG's first block but check them in the form of the
        tip, so nobody accepts one and no quorum forms."""
        self.move_blocks(self.nodes, SWITCH_BASE - self.height())
        base = self.nodes[0].getbestblockhash()
        self.wait_for_quorum_connections(base, 2, self.mninfo, wait_proc=lambda: self.bump_mocktime(1))
        for _ in range(11):
            self.move_blocks(self.nodes, 1)
        self.wait_until(self.phase_done)
        sessions = [s for s, _ in self.sessions()]
        self.log.info(f"{name}: {len(sessions)} sessions across V19")
        assert_equal({(s["receivedComplaints"], s["receivedPrematureCommitments"], s["badMembers"]) for s in sessions}, {(0, 0, 0)})
        self.move_blocks(self.nodes, 9)
        for quorums in self.on_all("quorum list", lambda n: n.quorum("list")).values():
            assert base not in quorums


if __name__ == "__main__":
    V19ReorgTrafficTest().main()
