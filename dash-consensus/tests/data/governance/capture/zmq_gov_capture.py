#!/usr/bin/env python3
"""ZQ1-8a: interface_zmq_dash.py's governance step (Core v24.0.3), every node on dashd, writing
the frames Core's ZMQ publisher sends on the four governance topics to a JSON file."""

import json
import sys
import time

import zmq

from interface_zmq_dash import DashZMQTest, ZMQPublisher
from test_framework.util import assert_equal

TOPICS = [
    ZMQPublisher.hash_governance_object,
    ZMQPublisher.raw_governance_object,
    ZMQPublisher.hash_governance_vote,
    ZMQPublisher.raw_governance_vote,
]


class GovCapture(DashZMQTest):
    def set_test_params(self):
        super().set_test_params()

    def add_options(self, parser):
        super().add_options(parser)
        parser.add_argument("--out", dest="capture_out", required=True)

    def recv_until(self, socket, want):
        frames = []
        counts = {}
        deadline = time.time() + 120
        while any(counts.get(t, 0) < n for t, n in want.items()):
            assert time.time() < deadline, f"timed out: {counts}"
            topic, body, seq = socket.recv_multipart()
            topic = topic.decode()
            counts[topic] = counts.get(topic, 0) + 1
            frames.append({"topic": topic, "body": body.hex(), "seq": int.from_bytes(seq, "little")})
        return frames

    def run_test(self):
        self.zmq_context = zmq.Context()
        try:
            self.nodes[0].sporkupdate("SPORK_17_QUORUM_DKG_ENABLED", 0)
            self.wait_for_sporks_same()
            self.mine_cycle_quorum()
            self.sync_blocks()
            self.wait_for_chainlocked_block_all_nodes(self.nodes[0].getbestblockhash())

            socket = self.zmq_context.socket(zmq.SUB)
            socket.set(zmq.RCVTIMEO, 60000)
            socket.connect(self.address)
            for pub in TOPICS:
                socket.setsockopt(zmq.SUBSCRIBE, pub.value.encode())
            time.sleep(1)

            proposal_rev = 1
            proposal_time = int(time.time())
            proposal_data = {
                "type": 1,
                "name": "Test",
                "start_epoch": proposal_time,
                "end_epoch": proposal_time + 60,
                "payment_amount": 5,
                "payment_address": self.nodes[0].getnewaddress(),
                "url": "https://dash.org"
            }
            proposal_hex = ''.join(format(x, '02x') for x in json.dumps(proposal_data).encode())
            collateral = self.nodes[0].gobject("prepare", "0", proposal_rev, proposal_time, proposal_hex)
            self.wait_for_instantlock(collateral)
            self.generate(self.nodes[0], 6, sync_fun=lambda: self.sync_blocks())
            rpc_proposal_hash = self.nodes[0].gobject("submit", "0", proposal_rev, proposal_time, proposal_hex, collateral)
            frames = self.recv_until(socket, {"hashgovernanceobject": 1, "rawgovernanceobject": 1})

            vote_many = self.nodes[0].gobject("vote-many", rpc_proposal_hash, "funding", "yes")
            self.log.info(f"vote-many: {vote_many}")
            rpc_votes = self.nodes[0].gobject("getcurrentvotes", rpc_proposal_hash)
            n_votes = len(rpc_votes)
            assert n_votes > 0
            frames += self.recv_until(socket, {"hashgovernancevote": n_votes, "rawgovernancevote": n_votes})

            hashes = [f["body"] for f in frames if f["topic"] == "hashgovernanceobject"]
            assert_equal(hashes, [rpc_proposal_hash])
            vote_hashes = [f["body"] for f in frames if f["topic"] == "hashgovernancevote"]
            for h in vote_hashes:
                assert h in rpc_votes, h

            out = {
                "dashd_version": self.nodes[0].getnetworkinfo()["subversion"],
                "dashd_version_rpc": self.nodes[0].getnetworkinfo()["version"],
                "proposal_hash_rpc": rpc_proposal_hash,
                "proposal_data_hex": proposal_hex,
                "collateral": collateral,
                "getcurrentvotes": rpc_votes,
                "getobject": self.nodes[0].gobject("get", rpc_proposal_hash),
                "frames": frames,
            }
            with open(self.options.capture_out, "w", encoding="utf8") as f:
                json.dump(out, f, indent=1)
            self.log.info(f"wrote {len(frames)} frames to {self.options.capture_out}")
        finally:
            self.zmq_context.destroy(linger=None)


if __name__ == '__main__':
    GovCapture().main()
