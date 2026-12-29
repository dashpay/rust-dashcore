#!/usr/bin/env python3
"""ZQ1-9a: interface_zmq_dash.py's recovered-signature, ChainLock and InstantSend steps (Core
v24.0.3), every node on dashd, writing the frames Core's ZMQ publisher sends on the six lock
topics to a JSON file, with the RPC answers for the same objects."""

import json
import random
import struct
import time

import zmq

from interface_zmq_dash import DashZMQTest, ZMQPublisher
from test_framework.messages import hash256, ser_string, uint256_to_string
from test_framework.util import assert_equal

TOPICS = [
    ZMQPublisher.hash_chain_lock,
    ZMQPublisher.raw_chain_lock_sig,
    ZMQPublisher.hash_tx_lock,
    ZMQPublisher.raw_tx_lock_sig,
    ZMQPublisher.hash_recovered_sig,
    ZMQPublisher.raw_recovered_sig,
]


class LockCapture(DashZMQTest):
    def set_test_params(self):
        super().set_test_params()

    def add_options(self, parser):
        super().add_options(parser)
        parser.add_argument("--out", dest="capture_out", required=True)

    def recv_until(self, socket, want, quiet=3):
        """Every frame until `want`'s counts arrive, then every frame until `quiet` seconds pass
        with none."""
        frames = []
        counts = {}
        deadline = time.time() + 120
        while any(counts.get(t, 0) < n for t, n in want.items()):
            assert time.time() < deadline, f"timed out: {counts}"
            frames.append(self.recv(socket, counts))
        socket.set(zmq.RCVTIMEO, quiet * 1000)
        try:
            while True:
                frames.append(self.recv(socket, counts))
        except zmq.Again:
            pass
        socket.set(zmq.RCVTIMEO, 60000)
        return frames

    def recv(self, socket, counts):
        topic, body, seq = socket.recv_multipart()
        topic = topic.decode()
        counts[topic] = counts.get(topic, 0) + 1
        return {"topic": topic, "body": body.hex(), "seq": int.from_bytes(seq, "little")}

    def getrecsig(self, request_id, msg_hash):
        self.wait_for_recovered_sig(request_id, msg_hash)
        return self.mninfo[0].get_node(self).quorum("getrecsig", 100, request_id, msg_hash)

    def run_test(self):
        self.zmq_context = zmq.Context()
        try:
            node = self.nodes[0]
            node.sporkupdate("SPORK_17_QUORUM_DKG_ENABLED", 0)
            self.wait_for_sporks_same()
            self.mine_cycle_quorum()
            self.sync_blocks()
            self.wait_for_chainlocked_block_all_nodes(node.getbestblockhash())
            time.sleep(1)

            socket = self.zmq_context.socket(zmq.SUB)
            socket.set(zmq.RCVTIMEO, 60000)
            socket.connect(self.address)
            for pub in TOPICS:
                socket.setsockopt(zmq.SUBSCRIBE, pub.value.encode())
            time.sleep(1)

            # test_chainlock_publishers / test_recovered_signature_publishers: one new block and
            # its ChainLock, whose recovered signature is published too.
            block_hash = self.generate(node, 1, sync_fun=self.no_op)[0]
            self.wait_for_chainlocked_block_all_nodes(block_hash)
            height = node.getblockcount()
            clsig_id = hash256(ser_string(b"clsig") + struct.pack("<I", height))[::-1].hex()
            clsig_recsig = self.getrecsig(clsig_id, block_hash)
            frames = self.recv_until(socket, {"hashchainlock": 1, "rawchainlocksig": 1,
                                              "hashrecoveredsig": 1, "rawrecoveredsig": 1})
            bestchainlock = node.getbestchainlock()
            assert_equal(bestchainlock["blockhash"], block_hash)
            chainlock = {
                "getbestchainlock": bestchainlock,
                "block_hex": node.getblock(block_hash, 0),
                "recsig_id": clsig_id,
                "getrecsig": clsig_recsig,
            }

            # test_recovered_signature_publishers: an arbitrary signing request.
            sign_id = uint256_to_string(random.getrandbits(256))
            sign_msg_hash = uint256_to_string(random.getrandbits(256))
            quorum_hash = node.quorum("selectquorum", 100, sign_id)["quorumHash"]
            for mn in self.get_quorum_masternodes(quorum_hash):
                mn.get_node(self).quorum("sign", 100, sign_id, sign_msg_hash)
            signed = {"id": sign_id, "msg_hash": sign_msg_hash,
                      "getrecsig": self.getrecsig(sign_id, sign_msg_hash)}
            frames += self.recv_until(socket, {"hashrecoveredsig": 1, "rawrecoveredsig": 1})

            # test_instantsend_publishers: a transaction and its InstantSend lock.
            raw_tx = self.create_raw_tx(node, node, 1, 1, 100)
            txid = node.sendrawtransaction(raw_tx["hex"])
            self.wait_for_instantlock(txid)
            frames += self.recv_until(socket, {"hashtxlock": 1, "rawtxlocksig": 1})
            islock = {
                "txid": txid,
                "tx_hex": raw_tx["hex"],
                "getislocks": node.getislocks([txid]),
            }

            out = {
                "dashd_version": node.getnetworkinfo()["subversion"],
                "dashd_version_rpc": node.getnetworkinfo()["version"],
                "v19": node.getdeploymentinfo()["deployments"].get("v19"),
                "chainlock": chainlock,
                "signed": signed,
                "islock": islock,
                "frames": frames,
            }
            with open(self.options.capture_out, "w", encoding="utf8") as f:
                json.dump(out, f, indent=1)
            self.log.info(f"wrote {len(frames)} frames to {self.options.capture_out}")
        finally:
            self.zmq_context.destroy(linger=None)


if __name__ == '__main__':
    LockCapture().main()
