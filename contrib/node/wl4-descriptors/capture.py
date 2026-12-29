#!/usr/bin/env python3
"""Records what dashd's descriptor wallets do, for `dashd-wallet`'s `spk::descriptor` tests.

usage: capture.py DASHD DATADIR > dashd.json

DATADIR is new and empty. dashd runs on regtest with `-keypool=4`. Each wallet of `wallets` holds
one descriptor. Its steps are what was asked for, what came back, and what `listdescriptors` says
then:

  import      `importdescriptors` with `range` (its end inclusive, as the command has it), `next`
              and `timestamp`
  new         `getnewaddress`
  used        a block pays the address of `index`
  refill      `keypoolrefill` with `size`
  encrypt     `encryptwallet`, which leaves the wallet locked
  unlock      `walletpassphrase`

`scripts` are `deriveaddresses` and `getaddressinfo` for indexes up to one past the range. The
descriptor ids are the keys of the wallet files. The keys come from the "abandon ... about"
mnemonic and from the bytes 11 and 22, repeated.
"""

import base64
import hashlib
import http.client
import json
import sqlite3
import subprocess
import sys
import time
from pathlib import Path

PORT = 29873
KEYPOOL = 4
NOW = 1_700_000_000
MNEMONIC = "abandon " * 11 + "about"
BASE58 = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"


class RpcError(Exception):
    pass


class Node:
    def __init__(self, dashd, datadir):
        args = [
            dashd, "-regtest", f"-datadir={datadir}", f"-rpcport={PORT}", f"-keypool={KEYPOOL}",
            "-listen=0", "-fallbackfee=0.0001", f"-mocktime={NOW}", "-server",
        ]
        self.dir = Path(datadir) / "regtest"
        self.process = subprocess.Popen(args, stdout=subprocess.DEVNULL)
        while True:
            try:
                self.auth = base64.b64encode((self.dir / ".cookie").read_bytes()).decode()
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
            raise RpcError(answer["error"]["message"])
        return answer["result"]


def sha256d(data):
    return hashlib.sha256(hashlib.sha256(data).digest()).digest()


def wif(byte, compressed):
    data = bytes([239]) + bytes([byte]) * 32 + (b"\x01" if compressed else b"")
    number = int.from_bytes(data + sha256d(data)[:4], "big")
    text = ""
    while number:
        number, digit = divmod(number, 58)
        text = BASE58[digit] + text
    return text


def chosen(info):
    fields = ["address", "scriptPubKey", "ismine", "solvable", "desc"]
    return {key: info[key] for key in fields if key in info}


def ids(node, wallet):
    """The ids in the keys of the wallet's `walletdescriptor` records, by descriptor."""
    node.call("unloadwallet", wallet, False)
    file = sqlite3.connect(node.dir / "wallets" / wallet / "wallet.dat")
    name = b"\x10walletdescriptor"
    out = {}
    for key, value in file.execute("SELECT key, value FROM main"):
        if key.startswith(name):
            long = value[0] == 253
            size, start = (int.from_bytes(value[1:3], "little"), 3) if long else (value[0], 1)
            text = value[start : start + size]
            out[text.decode()] = key[len(name) :].hex()
    file.close()
    return out


class Wallet:
    """A wallet with one descriptor. `text` has its secret keys, if any."""

    def __init__(self, node, name, text, active=True, keys=True):
        self.node, self.name, self.active = node, name, active
        self.text = node.call("getdescriptorinfo", text)["descriptor"]
        checksum = node.call("getdescriptorinfo", text)["checksum"]
        self.text = f"{text}#{checksum}"
        node.call("createwallet", name, not keys, True, "", False, True, False)
        self.steps = []

    def call(self, *args):
        return self.node.call(*args, wallet=self.name)

    def step(self, op, call, **args):
        record = {"op": op, **args}
        try:
            record["result"] = call()
        except RpcError as e:
            record["error"] = str(e)
        self.node.call("syncwithvalidationinterfacequeue")
        states = self.call("listdescriptors")["descriptors"]
        assert len(states) <= 1
        record["state"] = states[0] if states else None
        self.steps.append(record)

    def import_(self, timestamp, first=None, last=None, next_=None):
        request = {"desc": self.text, "timestamp": timestamp, "active": self.active}
        if first is not None:
            request.update(range=[first, last], next_index=next_)
        self.step("import", lambda: self.call("importdescriptors", [request])[0],
                  timestamp=timestamp, range=[first, last], next=next_)

    def new(self, times=1):
        for _ in range(times):
            self.step("new", lambda: self.call("getnewaddress"))

    def addresses(self, index):
        ranged = [[index, index]] if "*" in self.text else []
        try:
            return self.node.call("deriveaddresses", self.text, *ranged)
        except RpcError:
            return []

    def used(self, index):
        address = self.addresses(index)[-1]
        self.step("used", lambda: self.node.call("generatetoaddress", 1, address) and None, index=index)

    def refill(self, size):
        self.step("refill", lambda: self.call("keypoolrefill", size), size=size)

    def encrypt(self):
        self.step("encrypt", lambda: self.call("encryptwallet", "pass") and None)

    def unlock(self):
        self.step("unlock", lambda: self.call("walletpassphrase", "pass", 100000))

    def record(self):
        state = self.steps[-1]["state"]
        end = state["range"][1] + 1 if "range" in state else 1
        indexes = [0, end - 1, end] if "range" in state else [0]
        scripts = []
        for index in indexes:
            info = [self.call("getaddressinfo", address) for address in self.addresses(index)]
            scripts.append({"index": index, "addresses": [chosen(one) for one in info]})
        secret = None
        try:
            secret = self.call("listdescriptors", True)["descriptors"][0]["desc"]
        except RpcError:
            pass
        [(public, id_)] = ids(self.node, self.name).items()
        return {"name": self.name, "text": self.text, "public": public, "id": id_,
                "steps": self.steps, "scripts": scripts, "with_secrets": secret}


def own(node):
    node.call("createwallet", "own", False, True, "", False, True, False)
    call = lambda *args: node.call(*args, wallet="own")
    call("upgradetohd", MNEMONIC)
    start = call("listdescriptors")["descriptors"]
    external = [call("getnewaddress") for _ in range(6)]
    internal = [call("getrawchangeaddress") for _ in range(6)]
    public = call("listdescriptors")["descriptors"]
    out = {"created": NOW, "start": start, "descriptors": public, "external": external, "internal": internal,
           "info": [chosen(call("getaddressinfo", address)) for address in external[:2] + internal[:2]]}
    coinjoin = next(one["desc"] for one in public if "/9h/" in one["desc"])
    out["coinjoin"] = node.call("deriveaddresses", coinjoin, [0, 5])
    out["with_secrets"] = [one["desc"] for one in call("listdescriptors", True)["descriptors"]]
    out["ids"] = ids(node, "own")
    return out


def main():
    dashd, datadir = sys.argv[1:]
    node = Node(dashd, datadir)
    result = {"dashd": hashlib.sha256(Path(dashd).read_bytes()).hexdigest(), "keypool": KEYPOOL}
    result["own"] = own(node)
    secret = next(text for text in result["own"]["with_secrets"] if "/9h/" in text)
    tprv = secret.split("(")[1].split("/")[0]
    # Watched: the key of the first account, which no wallet below has the secret key of.
    tpub = result["own"]["start"][0]["desc"].split("]")[1].split("/")[0]
    one, two = wif(0x11, True), wif(0x22, False)
    wallets = []

    def start(name, text, *range_, **args):
        wallet = Wallet(node, name, text, **args)
        wallets.append(wallet)
        wallet.import_(1, *range_)
        return wallet

    # A range that grows, moves back and may not shrink.
    w = start("pkh", f"pkh({tprv}/0h/1/*)", 0, 5, 2)
    w.new(3)
    w.used(7)
    w.used(3)
    w.refill(10)
    w.new()
    w.import_(1000, 0, 3, 0)
    w.import_(1000, 1, 40, 1)
    w.import_(2000, 0, 25, 1)
    w.new()
    w.encrypt()
    w.new()

    # A range that does not start at 0, a watched key with an origin of its own.
    account = f"[d34db33f/44h/0h]{tpub}"
    w = start("watch", f"pkh({account}/0/*)", 3, 5, 4, keys=False)
    w.new(4)
    w.used(9)
    w.import_(5, 2, 12, 2)
    w.import_(5, 2, 20, 2)

    # A hardened last step needs the key for each index.
    w = start("hardened", f"pkh({tprv}/1h/2/*h)", 0, 2, 0)
    w.new(2)
    w.encrypt()
    w.new(3)
    w.used(4)
    w.new(2)
    w.refill(6)
    w.unlock()
    w.new()
    w.refill(6)

    w = start("multisig", f"sh(sortedmulti(2,{tprv}/3h/*h,{account}/7/*,{tprv}/8h/9/*))", 0, 1, 1)
    w.new(2)
    w.used(3)
    w.encrypt()
    w.new(5)

    w = start("shpkh", f"sh(pkh({tprv}/4/*))", 0, 1, 0)
    w.new(2)
    w = start("pk", f"pk({tprv}/5/*)", 0, 1, 0)
    w.new(2)
    w = start("bare", f"multi(1,{tprv}/6/*)", 0, 1, 0)
    w.new()

    w = start("combo", f"combo({tprv}/2h/*)", 0, 3, 1, active=False)
    w.used(2)
    w.new()
    w.used(5)
    w.refill(9)

    for name, text, args in [
        ("one", f"combo({one})", {}),
        ("uncompressed", f"combo([0badf00d/1/2h]{two})", {}),
        ("fixed", f"sh(multi(1,{one},{tprv}/1h/2))", {}),
        ("address", f"addr({result['own']['external'][0]})", {"keys": False}),
        ("raw", "raw(5187)", {"keys": False}),
    ]:
        w = start(name, text, active=False, **args)
        if name != "raw":
            w.used(0)
        w.refill(3)
        w.import_(7)

    result["wallets"] = [wallet.record() for wallet in wallets]
    json.dump(result, sys.stdout, indent=1)
    print()
    node.call("stop")
    node.process.wait()


if __name__ == "__main__":
    main()
