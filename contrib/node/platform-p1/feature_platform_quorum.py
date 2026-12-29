#!/usr/bin/env python3
# Copyright (c) 2026 The Dash Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
'''
feature_platform_quorum.py (rust-dashcore's contrib/node/platform-p1; not a Core test)

The P-1 calls (PRD 5.3) that need a live Platform quorum: `quorum dkgstatus` through a DKG,
`quorum platformsign`, `masternode status` and `quorum dkginfo`. The quorum has three evonodes,
two on dashd and one on rdashd; live-quorum.py runs this file so. Whatever the two dashd members
both say, rdashd must say too. Where they differ the value is each node's own (its share, its
index, its connections), and rdashd's must have the same place and type.
'''

import time

from test_framework.authproxy import JSONRPCException
from test_framework.test_framework import DashTestFramework
from test_framework.util import assert_equal

PLATFORM = 106


def differences(first, rust, second, at=""):
    """Where `rust` is not what the two dashd replies `first` and `second` allow."""
    if type(first) is not type(second):
        return [f"{at}: the dashds' {first!r} and {second!r}"]
    if type(rust) is not type(first):
        return [f"{at}: rdashd {rust!r}, dashd {first!r}"]
    if isinstance(first, dict):
        if list(first) != list(second):
            return [f"{at}: the dashds' keys {list(first)} and {list(second)}"]
        if list(rust) != list(first):
            return [f"{at}: rdashd's keys {list(rust)}, dashd's {list(first)}"]
        return [d for k in first for d in differences(first[k], rust[k], second[k], f"{at}.{k}")]
    if isinstance(first, list):
        if len(first) != len(second):
            return [f"{at}: the dashds' {first!r} and {second!r}"]
        if len(rust) != len(first):
            return [f"{at}: rdashd {rust!r}, dashd {first!r}"]
        return [d for i, r in enumerate(rust) for d in differences(first[i], r, second[i], f"{at}[{i}]")]
    return [f"{at}: rdashd {rust!r}, dashd {first!r}"] if first == second and rust != first else []


class PlatformQuorumTest(DashTestFramework):
    def add_options(self, parser):
        self.add_wallet_options(parser)

    def set_test_params(self):
        self.set_dash_test_params(1, 0, [["-deprecatedrpc=service"]], evo_count=3)
        self.members, self.phases = [], set()

    def skip_test_if_missing_module(self):
        self.skip_if_no_wallet()

    def reply(self, node, method, params):
        try:
            value = getattr(node, method)(*params)
        except JSONRPCException as e:
            return {"error": e.error, "status": e.http_status}
        if (method, params[0]) == ("quorum", "dkgstatus"):
            # Core keeps its sessions in an unordered map.
            for key in ("session", "quorumConnections"):
                value[key].sort(key=lambda s: (s["llmqType"], s["quorumIndex"]))
            # Each member's peers are its own, and how many a quorum has too: only the fields count.
            peers = [peer for quorum in value["quorumConnections"] for peer in quorum.pop("quorumConnections", [])]
            assert all(peer["proTxHash"] != value.get("proTxHash") for peer in peers)
            value["peers"] = sorted({" ".join(peer) for peer in peers})
        return value

    def alike(self, method, *params, timeout=60):
        """dashd's reply, once rdashd's is alike: a DKG message can reach one member later."""
        end = time.monotonic() + timeout
        while True:
            first, rust, second = (self.reply(node, method, params) for node in self.members)
            differ = differences(first, rust, second)
            if not differ:
                return first
            if time.monotonic() > end:
                raise AssertionError("\n".join([f"{method} {params}:"] + differ))
            time.sleep(0.2)

    def move_blocks(self, nodes, num_blocks):
        # mine_quorum calls this at the end of each phase, once the members have its messages.
        if self.members:
            for level in ([], [0], [1], [2]):
                status = self.alike("quorum", "dkgstatus", *level)
            self.phases |= {s["status"]["phase"] for s in status["session"] if s["llmqType"] == "llmq_test_platform"}
        super().move_blocks(nodes, num_blocks)

    def run_test(self):
        node = self.nodes[0]
        node.sporkupdate("SPORK_17_QUORUM_DKG_ENABLED", 0)
        self.wait_for_sporks_same()
        for _ in range(3):
            self.dynamically_add_masternode(evo=True)
        # Members come from the list 8 blocks below the cycle's base.
        self.generate(node, 10, sync_fun=self.no_op)
        self.sync_blocks()
        members = [mn.get_node(self) for mn in self.mninfo]
        rust = [n for n in members if self.rust_nodes.runs(n)]
        assert_equal(len(rust), 1)
        dashd = [n for n in members if n is not rust[0]]
        self.members = [dashd[0], rust[0], dashd[1]]

        self.log.info("masternode status and dkginfo, and dkgstatus through a DKG")
        assert_equal(self.alike("masternode", "status")["state"], "READY")
        self.alike("quorum", "dkginfo")
        quorum = self.mine_quorum(llmq_type_name="llmq_test_platform", llmq_type=PLATFORM)
        assert self.phases >= {1, 2, 3, 4, 5}, self.phases
        self.alike("quorum", "dkgstatus")

        self.log.info("platformsign: a share, then a signature that needs rdashd's")
        request, message, other = "aa" * 32, "bb" * 32, "cc" * 32
        share = self.alike("quorum", "platformsign", request, message, quorum, False)
        assert_equal((share["quorumHash"], share["id"], share["msgHash"]), (quorum, request, message))
        shares = [n.quorum("platformsign", request, message, quorum, False) for n in self.members]
        for key in ("quorumMember", "signature"):
            assert_equal(len({str(s[key]) for s in shares}), 3)
        self.alike("quorum", "platformsign", request, message, "", False)
        for n in self.members[:2]:
            assert_equal(n.quorum("platformsign", request, message, quorum), True)
        for n in self.members:
            self.wait_until(lambda: n.quorum("hasrecsig", PLATFORM, request, message))
        signature = self.alike("quorum", "getrecsig", PLATFORM, request, message)["sig"]
        assert_equal(self.alike("quorum", "verify", PLATFORM, request, message, signature, quorum), True)
        self.alike("quorum", "getrecsig", PLATFORM, request, other)
        for asked in (message, other):
            assert_equal(self.alike("quorum", "hasrecsig", PLATFORM, request, asked), asked == message)
            # Core knows no conflict in the Platform quorums.
            assert_equal(self.alike("quorum", "isconflicting", PLATFORM, request, asked), False)
        # The request again, and the request for another message.
        self.alike("quorum", "platformsign", request, message, quorum)
        self.alike("quorum", "platformsign", request, other, quorum)

        self.log.info("quorum sign, in the other quorum of the same block")
        llmq_test = 100
        share = self.alike("quorum", "sign", llmq_test, request, message, quorum, False)
        assert_equal((share["llmqType"], share["quorumHash"], share["id"]), (llmq_test, quorum, request))
        for n in self.members[:2]:
            assert_equal(n.quorum("sign", llmq_test, request, message, quorum), True)
        for n in self.members:
            self.wait_until(lambda: n.quorum("hasrecsig", llmq_test, request, message))
        self.alike("quorum", "getrecsig", llmq_test, request, message)
        for asked, conflicts in ((message, False), (other, True)):
            assert_equal(self.alike("quorum", "hasrecsig", llmq_test, request, asked), not conflicts)
            assert_equal(self.alike("quorum", "isconflicting", llmq_test, request, asked), conflicts)

        self.log.info("platformsign's refusals: an error, or false")
        for params in (["zz" * 32, message, quorum], [request, "11", quorum], [request, message, "11" * 32],
                       [request, message, "zz"], [request], [request, message, quorum, "x"]):
            refused = self.alike("quorum", "platformsign", *params)
            self.log.info(f"{params}: {refused}")
            assert refused is False or "error" in refused, params


if __name__ == '__main__':
    PlatformQuorumTest().main()
