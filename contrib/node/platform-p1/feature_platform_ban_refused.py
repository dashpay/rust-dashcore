#!/usr/bin/env python3
# Copyright (c) 2026 The Dash Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
'''
feature_platform_ban_refused.py (rust-dashcore's contrib/node/platform-p1; not a Core test)

A Platform ban, and a block that lifts it and is refused for its coinbase's amount (M4). Node 0 runs
dashd and node 1 rdashd; three more dashd evonodes sign the ban, as in Core's p2p_platform_ban.py. The
ban is the two platform_ban fields of the masternode's metaInfo: it has no PoSe ban. Both nodes get
the ban over P2P, then a block with the masternode's ProUpServTx and a coinbase one duff too high,
then the good block. dashd v24.0.7 lifts the ban before it checks the coinbase's amount
(evo/deterministicmns.cpp:737, validation.cpp:2874-2877), so the refused block already lifts it.
`protx info` must be the same on both nodes at each step. Blocks refused at other checks are not tried.
'''

import struct

from test_framework.blocktools import create_block, create_coinbase
from test_framework.messages import CTxOut, hash256, msg_platformban, ser_string, ser_uint256
from test_framework.p2p import P2PInterface
from test_framework.script import CScript
from test_framework.test_framework import DashTestFramework
from test_framework.util import assert_equal

PLATFORM = 106


class PlatformBanRefusedTest(DashTestFramework):
    def add_options(self, parser):
        self.add_wallet_options(parser)

    def set_test_params(self):
        self.set_dash_test_params(2, 0, evo_count=3)

    def skip_test_if_missing_module(self):
        self.skip_if_no_wallet()

    def alike(self, banned, height):
        """`protx info` of the masternode is the same on both nodes, with this ban state."""
        infos = [node.protx("info", self.mninfo[0].proTxHash) for node in self.nodes[:2]]
        for info in infos:
            # Which of its keys the node's own wallet holds.
            info.pop("wallet", None)
        assert_equal(infos[0], infos[1])
        meta = infos[0]["metaInfo"]
        assert_equal((meta["is_platform_banned"], meta["platform_ban_height_updated"]), (banned, height))
        self.log.info(f"both nodes: is_platform_banned {banned}, updated at {height}")

    def signed_ban(self):
        node = self.nodes[0]
        ban = msg_platformban(protx_hash=int(self.mninfo[0].proTxHash, 16), requested_height=node.getblockcount())
        request = ser_string(b"PlatformPoSeBan") + ser_uint256(ban.protx_hash) + struct.pack("<I", ban.requested_height)
        request_id = hash256(request)[::-1].hex()
        member = self.mninfo[1].get_node(self)
        ban.quorum_hash = int(member.quorum("selectquorum", PLATFORM, request_id)["quorumHash"], 16)
        signed = self.get_recovered_sig(request_id, f"{ban.calc_sha256():064x}", PLATFORM, use_platformsign=True)
        ban.sig = bytes.fromhex(signed["sig"])
        return ban

    def update_service(self):
        """A ProUpServTx of the masternode's in dashd's mempool: its txid."""
        node, mn = self.nodes[0], self.mninfo[0]
        funds = node.getnewaddress()
        node.sendtoaddress(funds, 1)
        txid = mn.update_service(node, True, f"127.0.0.1:{mn.nodePort}", hash256(b"node id")[:20].hex(), 22001, 22002,
                                 node.getnewaddress(), funds)
        # Old enough for a block without its InstantSend lock.
        self.bump_mocktime(10 * 60 + 1)
        self.wait_until(lambda: txid in [tx["hash"] for tx in node.getblocktemplate()["transactions"]])
        return txid

    def block(self, extra):
        """dashd's template as a block, its coinbase paying `extra` duffs more than allowed."""
        template = self.nodes[0].getblocktemplate()
        paid = [CTxOut(out["amount"], CScript(bytes.fromhex(out["script"])))
                for out in template["masternode"] + template["superblock"]]
        coinbase = create_coinbase(template["height"], dip4_activated=True, v20_activated=True)
        coinbase.vout[0].nValue = template["coinbasevalue"] - sum(out.nValue for out in paid) + extra
        coinbase.vout += paid
        coinbase.vExtraPayload = bytes.fromhex(template["coinbase_payload"])
        coinbase.rehash()
        block = create_block(tmpl=template, coinbase=coinbase, txlist=[tx["data"] for tx in template["transactions"]])
        block.solve()
        return block

    def run_test(self):
        dashd, rdashd = self.nodes
        assert_equal([self.rust_nodes.runs(node) for node in self.nodes], [False, True])
        dashd.sporkupdate("SPORK_17_QUORUM_DKG_ENABLED", 0)
        self.wait_for_sporks_same()
        for _ in range(3):
            self.dynamically_add_masternode(evo=True)
        # Members come from the list 8 blocks below the cycle's base.
        self.generate(dashd, 10, sync_fun=self.no_op)
        self.mine_quorum(llmq_type_name="llmq_test_platform", llmq_type=PLATFORM)
        self.sync_blocks()
        self.alike(False, 0)

        self.log.info("The ban, over P2P to each node")
        ban = self.signed_ban()
        # Each node gets every message and block from the test, not from the other node.
        self.disconnect_nodes(0, 1)
        assert_equal(rdashd.getpeerinfo(), [])
        for node in (dashd, rdashd):
            node.add_p2p_connection(P2PInterface()).send_and_ping(ban)
            self.wait_until(lambda: node.protx("info", self.mninfo[0].proTxHash)["metaInfo"]["is_platform_banned"])
        assert_equal(len(rdashd.getpeerinfo()), 1)
        self.alike(True, ban.requested_height)

        txid = self.update_service()
        tip, height = dashd.getbestblockhash(), dashd.getblockcount()
        assert_equal((rdashd.getbestblockhash(), rdashd.getblockcount()), (tip, height))
        self.alike(True, ban.requested_height)

        self.log.info("The block that lifts the ban, its coinbase one duff too high: refused, and the ban is lifted")
        refused = self.block(extra=1)
        assert txid in [tx.rehash() for tx in refused.vtx]
        for node in (dashd, rdashd):
            assert_equal(node.submitblock(refused.serialize().hex()), "bad-cb-amount")
            assert_equal(node.getbestblockhash(), tip)
        self.alike(False, height + 1)

        self.log.info("The good block")
        good = self.block(extra=0)
        assert txid in [tx.rehash() for tx in good.vtx]
        for node in (dashd, rdashd):
            assert_equal(node.submitblock(good.serialize().hex()), None)
            assert_equal(node.getbestblockhash(), good.hash)
        self.alike(False, height + 1)


if __name__ == '__main__':
    PlatformBanRefusedTest().main()
