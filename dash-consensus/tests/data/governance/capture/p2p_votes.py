#!/usr/bin/env python3
"""Fetches governance votes signed by voting keys from a public Dash node over P2P, with the voting
key ids of the same node's simplified masternode list. Standard library only.

  p2p_votes.py <peer ip> <port> <network magic hex> <tip block hash> <genesis block hash> <out.json>

Up to four votes of each outcome are kept, from different masternodes. The key a vote's signature
recovers to, over the signed message, must be a voting key of the list.
"""
import hashlib
import json
import os
import socket
import struct
import sys
import time

PROTOCOL = 70240
MSG_OBJECT, MSG_VOTE = 17, 18


def hashed(name, b):
    return bytes.fromhex(hashlib.new(name, b).hexdigest())


def dsha(b):
    return hashed("sha256", hashed("sha256", b))


P = 2**256 - 2**32 - 977
N = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141
G = (0x79BE667EF9DCBBAC55A06295CE870B07029BFCDB2DCE28D959F2815B16F81798,
     0x483ADA7726A3C4655DA4FBFC0E1108A8FD17B448A68554199C47D08FFB10D4B8)


def add(a, b):
    if a is None or b is None:
        return a or b
    if a[0] == b[0]:
        if (a[1] + b[1]) % P == 0:
            return None
        k = 3 * a[0] * a[0] * pow(2 * a[1], -1, P)
    else:
        k = (b[1] - a[1]) * pow(b[0] - a[0], -1, P)
    x = (k * k - a[0] - b[0]) % P
    return x, (k * (a[0] - x) - a[1]) % P


def mul(n, a):
    out = None
    while n:
        if n & 1:
            out = add(out, a)
        a, n = add(a, a), n >> 1
    return out


def recovered_key_id(signed, sig):
    """The hash160 of the key a 65-byte compact signature recovers to."""
    code = sig[0] - 27
    r, s = int.from_bytes(sig[1:33], "big"), int.from_bytes(sig[33:], "big")
    x = r + N * (code >> 1 & 1)
    y = pow(x * x * x + 7, (P + 1) // 4, P)
    if y & 1 != code & 1:
        y = P - y
    inv = pow(r, -1, N)
    key = add(mul(s * inv % N, (x, y)), mul(-int.from_bytes(signed, "big") * inv % N, G))
    x, y = (v.to_bytes(32, "big") for v in key)
    ser = bytes([2 + (y[-1] & 1)]) + x if code & 4 else b"\4" + x + y
    return hashed("ripemd160", hashed("sha256", ser))


def message_hash(vote):
    """`CMessageSigner` over `CGovernanceVote::GetSignatureString()`."""
    n, = struct.unpack_from("<I", vote, 32)
    outcome, signal, when = struct.unpack_from("<iiq", vote, 68)
    text = f"{vote[:32][::-1].hex()}-{n}|{vote[36:68][::-1].hex()}|{signal}|{outcome}|{when}"
    text = text.encode()
    return dsha(b"\x19DarkCoin Signed Message:\n" + bytes([len(text)]) + text)


def compact_size(n):
    return bytes([n]) if n < 0xFD else b"\xfd" + struct.pack("<H", n)


def varint(b, i):
    n = b[i]
    if n < 0xFD:
        return n, i + 1
    size = {0xFD: 2, 0xFE: 4, 0xFF: 8}[n]
    return int.from_bytes(b[i + 1:i + 1 + size], "little"), i + 1 + size


class Peer:
    def __init__(self, ip, port, magic):
        self.magic = magic
        self.sock = socket.create_connection((ip, port), 10)
        addr = struct.pack("<Q", 0) + bytes(18)
        self.send("version", struct.pack("<iQq", PROTOCOL, 0, int(time.time())) + addr + addr
                  + os.urandom(8) + bytes([9]) + b"/capture/" + struct.pack("<i", 0) + b"\0")
        self.subver = None
        self.wait("verack")

    def send(self, cmd, payload=b""):
        self.sock.sendall(self.magic + cmd.encode().ljust(12, b"\0")
                          + struct.pack("<I", len(payload)) + dsha(payload)[:4] + payload)

    def exactly(self, n):
        out = b""
        while len(out) < n:
            part = self.sock.recv(min(n - len(out), 1 << 16))
            if not part:
                raise EOFError("the peer closed the connection")
            out += part
        return out

    def read(self):
        head = self.exactly(24)
        assert head[:4] == self.magic
        cmd = head[4:16].rstrip(b"\0").decode()
        payload = self.exactly(struct.unpack_from("<I", head, 16)[0])
        assert dsha(payload)[:4] == head[20:24]
        if cmd == "ping":
            self.send("pong", payload)
        elif cmd == "version":
            n, i = varint(payload, 80)
            self.subver = payload[i:i + n].decode()
            self.send("verack")
        return cmd, payload

    def wait(self, want, seconds=60):
        self.sock.settimeout(seconds)
        while True:
            cmd, payload = self.read()
            if cmd == want:
                return payload

    def gather(self, want, quiet):
        """Every `want` message until none came for `quiet` seconds."""
        out, last = [], time.time()
        self.sock.settimeout(1)
        while time.time() - last < quiet:
            try:
                cmd, payload = self.read()
            except socket.timeout:
                continue
            if cmd == want:
                out.append(payload)
                last = time.time()
        return out

    def govsync(self, parent, kind):
        # A filter with no bit set holds nothing, so the node offers everything. For votes it may
        # not be empty: Core reads an object's hash with an empty filter as a request for the object.
        filt = b"\0" if kind == MSG_OBJECT else b"\1\0"
        self.send("govsync", parent + filt + struct.pack("<IIB", 1, 0, 0))
        found = []
        for inv in self.gather("inv", 4):
            n, i = varint(inv, 0)
            for k in range(n):
                t, h = struct.unpack_from("<I32s", inv, i + 36 * k)
                if t == kind and h not in found:
                    found.append(h)
        return found


def main():
    ip, port, magic, tip, genesis, out = sys.argv[1:]
    peer = Peer(ip, int(port), bytes.fromhex(magic))
    objects = peer.govsync(bytes(32), MSG_OBJECT)
    print(peer.subver, "objects", len(objects))
    peer.send("getmnlistd", bytes.fromhex(genesis)[::-1] + bytes.fromhex(tip)[::-1])
    diff = peer.wait("mnlistdiff")
    print("mnlistdiff", len(diff))
    votes, voters, kept = [], set(), {}
    for obj in objects:
        hashes = peer.govsync(obj, MSG_VOTE)[:300]
        if not hashes:
            continue
        peer.send("getdata", compact_size(len(hashes))
                  + b"".join(struct.pack("<I32s", MSG_VOTE, h) for h in hashes))
        raws = peer.gather("govobjvote", 3)
        for raw in raws:
            outcome, signal = struct.unpack_from("<ii", raw, 68)
            if raw[84] != 65 or raw[:36] in voters or kept.get(outcome, 0) == 4:
                continue
            key_id = recovered_key_id(message_hash(raw), raw[85:150])
            at = diff.find(key_id)
            if at < 0:
                print("no masternode with the key of", dsha(raw[:84])[::-1].hex())
                continue
            # A list entry: nVersion 2, proRegTxHash 32, confirmedHash 32, address 18, operator key
            # 48, voting key 20. From version 3 the address has no fixed length.
            if diff[at - 132:at - 130] not in (b"\1\0", b"\2\0"):
                continue
            voters.add(raw[:36])
            kept[outcome] = kept.get(outcome, 0) + 1
            votes.append({"vote": raw.hex(), "voting_key_id": key_id.hex(),
                          "pro_tx_hash": diff[at - 130:at - 98][::-1].hex()})
        print("object", obj[::-1].hex()[:10], "votes", len(hashes), "read", len(raws), kept)
        if len(kept) == 3 and min(kept.values()) == 4:
            break
    with open(out, "w") as f:
        json.dump({"peer": peer.subver, "tip": tip, "votes": votes}, f, indent=1)
        f.write("\n")


main()
