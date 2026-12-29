#!/usr/bin/env python3
"""ZQ1-8a: feature_governance.py's first trigger (Core v24.0.3), every node on dashd, with node 0
publishing the governance ZMQ topics; writes the frames Core's ZMQ publisher sends to a JSON file."""

import json
import time

import zmq

from feature_governance import DashGovernanceTest
from test_framework.governance import prepare_object
from test_framework.messages import uint256_to_string
from test_framework.util import assert_equal, p2p_port, satoshi_round

TOPICS = ["hashgovernanceobject", "rawgovernanceobject", "hashgovernancevote", "rawgovernancevote"]


class GovTriggerCapture(DashGovernanceTest):
    def add_options(self, parser):
        super().add_options(parser)
        parser.add_argument("--out", dest="capture_out", required=True)

    def set_test_params(self):
        super().set_test_params()
        self.address = f"tcp://127.0.0.1:{p2p_port(self.num_nodes + 1)}"
        self.extra_args = [list(a) for a in self.extra_args]
        self.extra_args[0] += [f"-zmqpub{t}={self.address}" for t in TOPICS]

    def skip_test_if_missing_module(self):
        self.skip_if_no_wallet()

    def drain(self, socket, frames, until, timeout=60):
        deadline = time.time() + timeout
        while time.time() < deadline:
            try:
                topic, body, seq = socket.recv_multipart(zmq.NOBLOCK)
            except zmq.Again:
                if until(frames):
                    return
                time.sleep(0.2)
                continue
            frames.append({"topic": topic.decode(), "body": body.hex(), "seq": int.from_bytes(seq, "little")})
        assert until(frames), f"timed out with {len(frames)} frames"

    def run_test(self):
        ctx = zmq.Context()
        try:
            socket = ctx.socket(zmq.SUB)
            socket.connect(self.address)
            for t in TOPICS:
                socket.setsockopt(zmq.SUBSCRIBE, t.encode())
            frames = []

            self.nodes[0].sporkupdate("SPORK_2_INSTANTSEND_ENABLED", 4070908800)
            self.wait_for_sporks_same()
            self.bump_mocktime(3)
            self.generate(self.nodes[0], 2, sync_fun=self.sync_blocks())
            self.bump_mocktime(3)
            self.generate(self.nodes[0], 3, sync_fun=self.sync_blocks())
            assert_equal(self.nodes[0].getblockcount(), 140)

            proposal_time = self.mocktime
            payout = self.nodes[0].getnewaddress()
            prep = prepare_object(self.nodes[0], 1, uint256_to_string(0), proposal_time, 1, "Proposal_0", satoshi_round("1.1"), payout)
            self.bump_mocktime(6)
            self.generate(self.nodes[0], 6, sync_fun=self.sync_blocks())
            p0 = self.nodes[0].gobject("submit", "0", 1, proposal_time, prep["hex"], prep["collateralHash"])
            self.wait_until(lambda: p0 in self.nodes[1].gobject("list"), timeout=15)
            self.nodes[0].gobject("vote-many", p0, "funding", "yes")
            self.wait_until(lambda: self.nodes[1].gobject("get", p0)["FundingResult"]["YesCount"] == self.mn_count, timeout=5)

            block_count = self.nodes[0].getblockcount()
            n = 10 - block_count % 20
            for _ in range(n - 1):
                self.bump_mocktime(1)
                self.generate(self.nodes[0], 1, sync_fun=self.sync_blocks())
            assert_equal(len(self.nodes[0].gobject("list", "valid", "triggers")), 0)
            self.bump_mocktime(1)
            self.generate(self.nodes[0], 1, sync_fun=self.sync_blocks())
            self.wait_until(lambda: len(self.nodes[0].gobject("list", "valid", "triggers")) == 1, timeout=15)
            for _ in range(3):
                self.bump_mocktime(1)
                self.generate(self.nodes[0], 1, sync_fun=self.sync_blocks())
            triggers = self.nodes[0].gobject("list", "valid", "triggers")

            def done(fs):
                raws = [f for f in fs if f["topic"] == "rawgovernancevote"]
                return sum(1 for f in fs if f["topic"] == "rawgovernanceobject") >= 2 and \
                    any(len(f["body"]) // 2 == 84 + 1 + 96 for f in raws)
            self.drain(socket, frames, done)
            self.drain(socket, frames, lambda fs: True, timeout=3)

            out = {
                "dashd_version": self.nodes[0].getnetworkinfo()["subversion"],
                "dashd_version_rpc": self.nodes[0].getnetworkinfo()["version"],
                "proposal_hash_rpc": p0,
                "triggers": triggers,
                "votes": {h: self.nodes[0].gobject("getcurrentvotes", h) for h in [p0, *triggers]},
                "frames": frames,
            }
            with open(self.options.capture_out, "w", encoding="utf8") as f:
                json.dump(out, f, indent=1)
            self.log.info(f"wrote {len(frames)} frames to {self.options.capture_out}")
        finally:
            ctx.destroy(linger=None)


if __name__ == '__main__':
    GovTriggerCapture().main()
