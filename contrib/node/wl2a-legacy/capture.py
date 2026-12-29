#!/usr/bin/env python3
"""Records what dashd's legacy wallets do, for the tests of `dashd-wallet`'s `spk::legacy`.

usage: capture.py DASHD DATADIR > dashd.json

DATADIR is new and empty. dashd runs on regtest without peers. The mnemonic and its passphrase are a
test vector of Core's src/test/data/bip39_vectors.json; the other secret keys are hashes of the tags
in this file. The keys of the wallet without an HD chain are random, so only their public keys and
their number are recorded.

Each wallet is a list of steps. A step has the call, its answer, `getwalletinfo`'s fields of the key
pool after it and, where the call says so, `getaddressinfo` of the addresses the test follows.
"""

import base64
import hashlib
import hmac
import http.client
import json
import subprocess
import sys
import time
from pathlib import Path

PORT = 29885
NOW = 1_700_000_000
KEYPOOL = 3
MNEMONIC = "legal winner thank year wave sausage worth useful legal winner thank yellow"
PASSPHRASE = "TREZOR"
SECP_P = 2**256 - 2**32 - 977
SECP_N = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141
SECP_G = (
    0x79BE667EF9DCBBAC55A06295CE870B07029BFCDB2DCE28D959F2815B16F81798,
    0x483ADA7726A3C4655DA4FBFC0E1108A8FD17B448A68554199C47D08FFB10D4B8,
)
POOL_FIELDS = [
    "keypoololdest", "keypoolsize", "keypoolsize_hd_internal", "timefirstkey", "hdchainid",
    "hdaccounts",
]
INFO_FIELDS = [
    "scriptPubKey", "ismine", "iswatchonly", "solvable", "desc", "pubkey", "hex", "timestamp",
    "hdchainid", "hdkeypath", "hdmasterfingerprint",
]


class RpcError(Exception):
    pass


class Node:
    def __init__(self, dashd, datadir, now, *args):
        self.time = now
        self.cookie = Path(datadir) / "regtest" / ".cookie"
        args = [
            dashd, "-regtest", f"-datadir={datadir}", f"-rpcport={PORT}", "-listen=0",
            "-connect=0", f"-mocktime={now}", f"-keypool={KEYPOOL}", "-server",
            "-createwalletbackups=0", *args,
        ]
        self.process = subprocess.Popen(args, stdout=subprocess.DEVNULL)
        while True:
            try:
                self.auth = base64.b64encode(self.cookie.read_bytes()).decode()
                self.call("getblockcount")
                return
            except (OSError, RpcError, http.client.HTTPException):
                assert self.process.poll() is None, "dashd ended"
                time.sleep(0.2)

    def call(self, method, *params, wallet=None):
        http_ = http.client.HTTPConnection("127.0.0.1", PORT, timeout=120)
        path = f"/wallet/{wallet}" if wallet else "/"
        body = json.dumps({"method": method, "params": params, "id": 0})
        http_.request("POST", path, body, {"Authorization": f"Basic {self.auth}"})
        answer = json.loads(http_.getresponse().read())
        if answer["error"]:
            raise RpcError(answer["error"])
        return answer["result"]

    def stop(self):
        self.call("stop")
        self.process.wait()


class Wallet:
    """A wallet, and the steps that were taken with it."""

    def __init__(self, node, name, watch_only=False, blank=False):
        self.node, self.name, self.steps = node, name, []
        self.follow = []
        node.call("createwallet", name, watch_only, blank, "", False, False, False)
        self.note({"call": "createwallet", "time": self.now()})

    def now(self):
        return self.node.time

    def note(self, step):
        info = self.node.call("getwalletinfo", wallet=self.name)
        step["pool"] = {field: info[field] for field in POOL_FIELDS if field in info}
        self.steps.append(step)
        return step.get("result")

    def do(self, method, *params, info=False, **more):
        step = {"call": method, "params": params, "time": self.now(), **more}
        try:
            step["result"] = self.node.call(method, *params, wallet=self.name)
        except RpcError as e:
            step["error"] = e.args[0]
        if info:
            step["info"] = [self.info(address) for address in self.follow]
        return self.note(step)

    def info(self, address):
        info = self.node.call("getaddressinfo", address, wallet=self.name)
        return {"address": address} | {field: info[field] for field in INFO_FIELDS if field in info}

    def block(self, descriptor, script):
        """A block that pays to a script: whether the wallet took it, and as what."""
        [block] = self.node.call("generatetodescriptor", 1, checksum(self.node, descriptor))
        self.node.call("syncwithvalidationinterfacequeue")
        header = self.node.call("getblock", block)
        step = {"call": "block", "script": script, "time": self.now(), "block_time": header["time"]}
        try:
            # Without watch-only outputs, then with them.
            spendable, mine = (
                self.node.call("gettransaction", header["tx"][0], watched, wallet=self.name)
                for watched in [False, True]
            )
            assert mine["details"]
            step["mine"] = "spendable" if spendable["details"] else "watch-only"
        except RpcError:
            step["mine"] = "no"
        self.note(step)


def checksum(node, descriptor):
    return f"{descriptor}#{node.call('getdescriptorinfo', descriptor)['checksum']}"


def at(node, time):
    node.time = time
    node.call("setmocktime", time)


def add(a, b):
    if a is None:
        return b
    if a[0] == b[0] and a[1] != b[1]:
        return None
    if a == b:
        slope = 3 * a[0] * a[0] * pow(2 * a[1], -1, SECP_P)
    else:
        slope = (b[1] - a[1]) * pow(b[0] - a[0], -1, SECP_P)
    x = (slope * slope - a[0] - b[0]) % SECP_P
    return x, (slope * (a[0] - x) - a[1]) % SECP_P


def base58check(payload):
    alphabet = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"
    data = payload + hashlib.sha256(hashlib.sha256(payload).digest()).digest()[:4]
    n, out = int.from_bytes(data, "big"), ""
    while n:
        n, digit = divmod(n, 58)
        out = alphabet[digit] + out
    return "1" * (len(data) - len(data.lstrip(b"\0"))) + out


class Key:
    def __init__(self, tag, compressed=True):
        secret = hashlib.sha256(b"wl2a-legacy " + tag.encode()).digest()
        point, power, n = None, SECP_G, int.from_bytes(secret, "big")
        while n:
            if n & 1:
                point = add(point, power)
            power, n = add(power, power), n >> 1
        x, y = (n.to_bytes(32, "big") for n in point)
        self.pubkey = (bytes([2 + (y[-1] & 1)]) + x if compressed else b"\x04" + x + y).hex()
        self.wif = base58check(b"\xef" + secret + (b"\x01" if compressed else b""))


def p2pk(pubkey):
    return f"{len(pubkey) // 2:02x}{pubkey}ac"


def multisig(required, *pubkeys):
    keys = "".join(f"{len(key) // 2:02x}{key}" for key in pubkeys)
    return f"{0x50 + required:x}{keys}{0x50 + len(pubkeys):x}ae"


def master(seed):
    node = hmac.new(b"Bitcoin seed", bytes.fromhex(seed), hashlib.sha512).digest()
    return base58check(bytes.fromhex("04358394") + bytes(9) + node[32:] + b"\0" + node[:32])


def hd(node):
    """A wallet with an HD chain: its pool, what uses it up, and a lock."""
    w = Wallet(node, "hd")
    seed = node.call("dumphdinfo", wallet="hd")["hdseed"]
    public = checksum(node, f"pkh({master(seed)}/44h/1h/0h/0/*)")
    external = node.call("deriveaddresses", public, [0, 40])
    script = lambda address: node.call("validateaddress", address)["scriptPubKey"]

    at(node, NOW + 100)
    w.follow = external[:6]
    w.do("getnewaddress", info=True)
    w.do("getrawchangeaddress")
    w.do("keypoolrefill", 5)
    at(node, NOW + 200)
    w.block(f"addr({external[2]})", script(external[2]))
    # Index 4 leaves the pool with the older ones, and the P2PK script of index 6 changes nothing.
    w.block(f"addr({external[4]})", script(external[4]))
    pubkey = node.call("getaddressinfo", external[6], wallet="hd")["pubkey"]
    w.block(f"pk({pubkey})", p2pk(pubkey))
    # A multisig with that key does not either, but its address behind P2SH does.
    w.do("addmultisigaddress", 1, [pubkey])
    multi = multisig(1, pubkey)
    w.block(f"sh(multi(1,{pubkey}))", script(node.call("decodescript", multi)["p2sh"]))
    w.block(f"multi(1,{pubkey})", multi)
    pkh = script(external[6])
    w.do("importaddress", pkh, "", False, True)
    w.block(f"sh(pkh({pubkey}))", script(node.call("decodescript", pkh)["p2sh"]))
    w.follow = [external[4], external[6], external[7], node.call("decodescript", pkh)["p2sh"]]
    w.do("newkeypool", info=True)
    w.do("getnewaddress")
    w.do("encryptwallet", "test")
    w.do("getnewaddress")
    for _ in range(3):
        w.do("getnewaddress")
        w.do("getrawchangeaddress")
    w.do("walletpassphrase", "test", 1000)
    w.do("keypoolrefill", 2)
    w.do("walletlock")
    w.do("newkeypool")
    w.do("getnewaddress")
    return {"seed": seed, "external": external, "steps": w.steps}


def restored(node, first):
    """The same chain in a wallet made later, which finds the payments of the first one."""
    at(node, NOW + 10_000)
    w = Wallet(node, "restored")
    w.follow = first["external"][:12]
    paid = [step for step in first["steps"] if step["call"] == "block"]
    w.do("rescanblockchain", info=True, blocks=[[one["script"], one["block_time"]] for one in paid])
    w.do("getnewaddress")
    return w.steps


def loose(node):
    """A wallet without an HD chain, as wallet_keypool.py has it."""
    w = Wallet(node, "loose")
    w.do("getnewaddress")
    w.do("getrawchangeaddress")
    w.do("encryptwallet", "test")
    for _ in range(4):
        w.do("getnewaddress")
    w.do("walletpassphrase", "test", 1000)
    at(node, node.time + 100)
    w.do("keypoolrefill", 4)
    w.do("walletlock")
    for _ in range(5):
        w.do("getrawchangeaddress")
    return w.steps


def imports(node):
    """Everything that can make a script the wallet's, in turn."""
    w = Wallet(node, "imports", blank=True)
    a, b, c, d = Key("a"), Key("b"), Key("c", compressed=False), Key("d")
    pkh = lambda key: node.call("deriveaddresses", checksum(node, f"pkh({key.pubkey})"))[0]
    script = lambda address: node.call("validateaddress", address)["scriptPubKey"]
    p2sh = lambda redeem: node.call("decodescript", redeem)["p2sh"]
    inner = script(pkh(a))
    nested = script(p2sh(inner))
    nest = node.call("deriveaddresses", checksum(node, f"sh(pkh({b.pubkey}))"))[0]
    both, one = multisig(2, a.pubkey, c.pubkey), multisig(1, a.pubkey, d.pubkey)
    # decodescript gives no P2SH form of a P2SH script.
    twice = "a914" + hash160(nested) + "87"
    twice = node.call("deriveaddresses", checksum(node, f"raw({twice})"))[0]
    w.follow = [
        pkh(a), pkh(b), pkh(c), pkh(d), p2sh(inner), twice, nest, p2sh(both), p2sh(one),
        p2sh(p2pk(b.pubkey)),
    ]
    run = lambda *args: w.do(*args, info=True)
    run("importpubkey", a.pubkey, "", False)
    w.block(f"pk({a.pubkey})", p2pk(a.pubkey))
    run("importaddress", inner, "", False, True)
    run("importaddress", nested, "", False, True)
    run("importprivkey", a.wif, "", False)
    w.block(f"pk({a.pubkey})", p2pk(a.pubkey))
    run("importaddress", both, "", False, True)
    w.block(f"raw({both})", both)
    run("importprivkey", c.wif, "", False)
    w.block(f"raw({both})", both)
    w.block(f"addr({p2sh(both)})", script(p2sh(both)))
    run("addmultisigaddress", 1, [a.pubkey, d.pubkey])
    w.block(f"raw({one})", one)
    run("importaddress", nest, "", False, False)
    run("importaddress", p2pk(b.pubkey), "", False, False)
    w.block(f"sh(pk({b.pubkey}))", script(p2sh(p2pk(b.pubkey))))
    run("importprivkey", b.wif, "", False)
    w.block(f"sh(pk({b.pubkey}))", script(p2sh(p2pk(b.pubkey))))
    run("importmulti", [{
        "scriptPubKey": {"address": pkh(d)}, "timestamp": NOW - 5000, "pubkeys": [d.pubkey],
        "watchonly": True,
    }], {"rescan": False})
    run("importmulti", [{
        "scriptPubKey": {"address": pkh(d)}, "timestamp": NOW - 6000, "keys": [d.wif],
    }], {"rescan": False})
    w.do("getnewaddress")
    return {"pubkeys": [key.pubkey for key in [a, b, c, d]], "steps": w.steps}


def hash160(data):
    return hashlib.new("ripemd160", hashlib.sha256(bytes.fromhex(data)).digest()).hexdigest()


def watch(node):
    """A wallet that never has secret keys, whose pool has imported public keys."""
    w = Wallet(node, "watch", watch_only=True)
    keys = [Key(f"pool {i}") for i in range(5)]
    descriptor = lambda i: checksum(node, f"pkh([d34db33f/44h/1h/0h/0/{i}]{keys[i].pubkey})")
    w.follow = [
        node.call("deriveaddresses", checksum(node, f"pkh({key.pubkey})"))[0] for key in keys
    ]
    at(node, node.time + 100)
    entry = lambda i, internal: {
        "desc": descriptor(i), "timestamp": NOW - 1000 * i, "watchonly": True, "keypool": True,
        "internal": internal,
    }
    for i, internal in enumerate([False, False, True, True]):
        w.do("importmulti", [entry(i, internal)], {"rescan": False}, info=True)
    w.do("importpubkey", keys[4].pubkey, "", False, info=True)
    for method in ["getnewaddress", "getrawchangeaddress"] * 3:
        w.do(method)
    w.do("newkeypool")
    return {"pubkeys": [key.pubkey for key in keys], "steps": w.steps}


def main():
    dashd, datadir = sys.argv[1:]
    result = {"dashd": hashlib.sha256(Path(dashd).read_bytes()).hexdigest(), "keypool": KEYPOOL}
    result |= {"mnemonic": MNEMONIC, "passphrase": PASSPHRASE}
    seeded = [f"-mnemonic={MNEMONIC}", f"-mnemonicpassphrase={PASSPHRASE}"]
    node = Node(dashd, datadir, NOW, *seeded)
    result["hd"] = hd(node)
    result["restored"] = restored(node, result["hd"])
    result["imports"] = imports(node)
    result["watch"] = watch(node)
    node.stop()
    node = Node(dashd, datadir, NOW + 20_000, "-usehd=0")
    result["loose"] = loose(node)
    node.stop()
    json.dump(result, sys.stdout, indent=1)
    print()


if __name__ == "__main__":
    main()
