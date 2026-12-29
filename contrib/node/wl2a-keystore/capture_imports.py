#!/usr/bin/env python3
"""Records what dashd's `importdescriptors` does, for `dashd-wallet`'s import tests.

usage: capture_imports.py DASHD DATADIR > imports.json

DATADIR is new and empty. dashd runs on regtest with a key pool of 3. Every key is made from a byte
repeated 32 times. A step is one call; after it comes what the wallet shows of itself and of every
address that a step before it named. Of several descriptors with an address, dashd shows the one
that is first in its memory, so `parent_desc` and `timestamp` of such an address vary between runs.
"""

import hashlib
import hmac
import json
import socket
import sys
from pathlib import Path

import capture
from capture import MNEMONIC, NOW, PASSPHRASE, Node

ALPHABET = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"
INFO = [
    "address", "scriptPubKey", "ismine", "solvable", "parent_desc", "ischange", "timestamp",
    "hdkeypath", "labels",
]


def sha256(data):
    return bytes.fromhex(hashlib.sha256(data).hexdigest())


def base58(data):
    data += sha256(sha256(data))[:4]
    number, text = int.from_bytes(data, "big"), ""
    while number:
        number, digit = divmod(number, 58)
        text = ALPHABET[digit] + text
    return text


def wif(byte, compressed=True):
    return base58(b"\xef" + bytes([byte]) * 32 + b"\1" * compressed)


def tprv(byte):
    root = hmac.new(b"Bitcoin seed", bytes([byte]) * 32, hashlib.sha512).hexdigest()
    return base58(bytes.fromhex("04358394" + "00" * 9 + root[64:] + "00" + root[:64]))


class Wallet:
    def __init__(self, node, name, **options):
        node.create(name, **options)
        self.node, self.name = node, name
        self.addresses, self.steps = [], []

    def call(self, *args):
        return self.node.call(*args, wallet=self.name)

    def step(self, call, answer, addresses=()):
        self.addresses += [a for a in addresses if a not in self.addresses]
        info = self.call("getwalletinfo")
        shown = [self.call("getaddressinfo", address) for address in self.addresses]
        self.steps.append({
            **call,
            "answer": answer,
            "descriptors": self.call("listdescriptors")["descriptors"],
            # An error when a key of one of them is missing.
            "with_secrets": self.node.error("listdescriptors", True, wallet=self.name),
            "sizes": [info["keypoolsize"], info.get("keypoolsize_hd_internal", 0)],
            "info": [{key: one[key] for key in INFO if key in one} for one in shown],
        })

    def descriptor(self, desc, **request):
        info = self.node.call("getdescriptorinfo", desc)
        request = {"desc": f"{desc}#{info['checksum']}", "timestamp": NOW - 1000, **request}
        [answer] = self.call("importdescriptors", [request])
        assert not answer.get("warnings") or "range" not in answer["warnings"][0], answer
        answer.pop("warnings", None)
        addresses = []
        if not desc.startswith(("raw", "multi")) and answer["success"]:
            ranged = [[0, 9]] if info["isrange"] and "*h" not in desc else []
            if "*h" not in desc and not desc.startswith("combo"):
                addresses = self.node.call("deriveaddresses", f"{desc}#{info['checksum']}", *ranged)
        self.step({"import": request}, answer, addresses)

    def address(self, method):
        answer = self.node.error(method, wallet=self.name)
        self.step({"call": method}, answer, [answer["result"]] if "result" in answer else [])

    def pay(self, address):
        self.node.call("generatetoaddress", 1, address)
        self.node.call("syncwithvalidationinterfacequeue")
        self.step({"pay": address}, None)


def with_keys(node):
    w = Wallet(node, "keys", blank=True)
    master = tprv(7)
    receive, change = f"pkh({master}/0/*)", f"pkh({master}/1/*h)"
    w.descriptor(f"combo({wif(1)})", label="coinbase")
    w.descriptor(f"pkh({wif(1)})", label="again", timestamp=NOW - 5000)
    w.descriptor(receive, range=[0, 4], next_index=2, active=True)
    w.descriptor(change, range=[0, 3], active=True, internal=True)
    w.address("getnewaddress")
    w.address("getrawchangeaddress")
    w.descriptor(f"combo({master}/0/*)", range=[0, 5])
    w.descriptor(receive, range=[0, 2], active=True)
    w.descriptor(receive, range=[0, 8], next_index=1, active=True, internal=True)
    w.address("getnewaddress")
    w.address("getrawchangeaddress")
    w.descriptor(change, range=[0, 5], internal=True)
    w.address("getrawchangeaddress")
    w.descriptor(receive, range=[0, 8], next_index=3, active=True)
    w.descriptor(change, range=[0, 7], next_index=5, active=True, internal=True)
    # In the range of both the receiving descriptor and the combo().
    w.pay(node.call("deriveaddresses", w.steps[2]["import"]["desc"], [7, 7])[0])
    public = node.call("getdescriptorinfo", f"pk({wif(3)})")["descriptor"][3:69]
    w.descriptor(f"sh(multi(1,{wif(2)},{public}))", internal=True)
    w.descriptor(f"combo({wif(4, compressed=False)})")
    w.descriptor(change, range=[0, 9], internal=True)
    w.address("getrawchangeaddress")
    return w.steps


def watch(node):
    w = Wallet(node, "watch", blank=True, watch_only=True)
    key = lambda byte: node.call("getdescriptorinfo", f"pk({wif(byte)})")["descriptor"][3:69]
    account = node.call("getdescriptorinfo", f"pkh({tprv(8)}/*)")["descriptor"][4:].split("/")[0]
    address = node.call("deriveaddresses", node.call("getdescriptorinfo", f"pkh({key(1)})")["descriptor"])[0]
    w.descriptor(f"addr({address})", label="address")
    w.descriptor("raw(51)", label="raw")
    w.descriptor(f"pkh({key(1)})", label="key")
    w.descriptor(f"combo({key(2)})", internal=True)
    w.descriptor(f"pkh({account}/5/*)", range=[0, 1], active=True)
    w.address("getnewaddress")
    w.address("getnewaddress")
    return w.steps


def own(node):
    w = Wallet(node, "own")
    listed = w.call("listdescriptors", True)["descriptors"]
    find = lambda **like: next(
        one["desc"].split("#")[0] for one in listed if all(one.get(k) == v for k, v in like.items())
    )
    external, coinjoin = find(internal=False), find(coinjoin=True)
    w.address("getnewaddress")
    w.descriptor(external, range=[0, 6], next_index=2)
    w.address("getnewaddress")
    w.descriptor(coinjoin, range=[0, 4], active=True)
    w.address("getnewaddress")
    w.descriptor(f"combo({wif(1)})", label="one")
    return w.steps


def main():
    dashd, datadir = sys.argv[1:]
    with socket.create_server(("127.0.0.1", 0)) as free:
        capture.PORT = free.getsockname()[1]
    seed = [f"-mnemonic={MNEMONIC}", f"-mnemonicpassphrase={PASSPHRASE}"]
    node = Node(dashd, datadir, "-keypool=3", "-unsafesqlitesync", *seed)
    result = {
        "dashd": hashlib.sha256(Path(dashd).read_bytes()).hexdigest(),
        "keys": with_keys(node),
        "watch": watch(node),
        "own": own(node),
    }
    node.stop()
    json.dump(result, sys.stdout, indent=1)
    print()


if __name__ == "__main__":
    main()
