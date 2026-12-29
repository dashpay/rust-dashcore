#!/usr/bin/env python3
"""Records what dashd's new descriptor wallets do, for `dashd-wallet`'s keystore tests.

usage: capture.py DASHD DATADIR > dashd.json

DATADIR is new and empty. dashd runs on regtest with its default `-keypool`. The mnemonic and its
passphrase are a test vector of Core's src/test/data/bip39_vectors.json. `sizes` are
`getwalletinfo`'s fields of the key pool after each step.
"""

import base64
import hashlib
import http.client
import json
import subprocess
import sys
import time
from pathlib import Path

PORT = 29883
NOW = 1_700_000_000
MNEMONIC = "legal winner thank year wave sausage worth useful legal winner thank yellow"
PASSPHRASE = "TREZOR"


class RpcError(Exception):
    pass


class Node:
    def __init__(self, dashd, datadir, *args):
        self.cookie = Path(datadir) / "regtest" / ".cookie"
        args = [
            dashd, "-regtest", f"-datadir={datadir}", f"-rpcport={PORT}", "-listen=0",
            f"-mocktime={NOW}", "-server", *args,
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

    def error(self, *args, **kwargs):
        try:
            return {"result": self.call(*args, **kwargs)}
        except RpcError as e:
            return e.args[0]

    def create(self, name, watch_only=False, blank=False):
        return self.error("createwallet", name, watch_only, blank, "", False, True, False)

    def stop(self):
        self.call("stop")
        self.process.wait()


def keyed(node):
    node.create("w")
    call = lambda *args: node.call(*args, wallet="w")
    out = {"created": NOW, "mnemonic": MNEMONIC, "passphrase": PASSPHRASE, "sizes": []}

    def size(step):
        info = call("getwalletinfo")
        keys = ["keypoololdest", "keypoolsize", "keypoolsize_hd_internal", "hdchainid"]
        out["sizes"].append({"step": step, **{key: info[key] for key in keys if key in info}})

    size("create")
    out["start"] = call("listdescriptors")["descriptors"]
    out["external"] = [call("getnewaddress", label) for label in ["", "a", "b"]]
    size("three external")
    out["internal"] = [call("getrawchangeaddress") for _ in range(2)]
    size("two internal")
    public = next(one["desc"] for one in out["start"] if one.get("internal") is False)
    unused = node.call("deriveaddresses", public, [7, 9])
    addresses = out["external"] + out["internal"] + unused
    out["info"] = [call("getaddressinfo", address) for address in addresses]
    out["signature"] = {"message": "wl2a", "signature": call("signmessage", out["external"][1], "wl2a")}
    call("keypoolrefill", 1005)
    size("refill 1005")

    [block] = node.call("generatetoaddress", 1, unused[1])
    node.call("syncwithvalidationinterfacequeue")
    size("a block pays index 8")
    out["used"] = [call("getaddressinfo", address) for address in unused]
    [received] = call("listtransactions")
    out["parent_descs"] = received["parent_descs"]
    out["labels"] = call("getaddressesbylabel", "")
    out["next"] = call("getnewaddress")
    call("unloadwallet")
    node.call("loadwallet", "w")
    size("load")
    out["descriptors"] = call("listdescriptors")["descriptors"]
    out["with_secrets"] = call("listdescriptors", True)["descriptors"]
    return out


def without_keys(node, name, **options):
    node.create(name, **options)
    call = lambda *args: node.error(*args, wallet=name)
    info = call("getwalletinfo")["result"]
    return {
        "getnewaddress": call("getnewaddress"),
        "getrawchangeaddress": call("getrawchangeaddress"),
        "keypoolrefill": call("keypoolrefill"),
        "listdescriptors": call("listdescriptors", True),
        "keypoolsize": info["keypoolsize"],
        "keypoolsize_hd_internal": info.get("keypoolsize_hd_internal"),
    }


def second_mnemonic(node, name):
    """Whether a wallet made next still uses `-mnemonic`."""
    node.create(name)
    listed = node.call("listdescriptors", True, wallet=name)["descriptors"]
    return listed[0]["mnemonic"] == MNEMONIC


def main():
    dashd, datadir = sys.argv[1:]
    result = {"dashd": hashlib.sha256(Path(dashd).read_bytes()).hexdigest()}
    node = Node(dashd, datadir, f"-mnemonic={MNEMONIC}", f"-mnemonicpassphrase={PASSPHRASE}")
    result["keyed"] = keyed(node)
    result["mnemonic_used_twice"] = second_mnemonic(node, "second")
    result["blank"] = without_keys(node, "blank", blank=True)
    result["watch_only"] = without_keys(node, "watch-only", watch_only=True)
    node.stop()

    refused = {}
    for name, args in {
        "checksum": ["-mnemonic=" + "abandon " * 11 + "abandon"],
        "passphrase of 249": ["-mnemonicpassphrase=" + "p" * 249],
        "passphrase of 257, long allowed": [
            "-allow-deprecated-long-mnemonics", "-mnemonicpassphrase=" + "p" * 257,
        ],
    }.items():
        node = Node(dashd, datadir, *args)
        refused[name] = {
            "error": node.create(f"refused {name}"),
            "again": node.create(f"refused {name} again"),
        }
        node.stop()
    result["refused"] = refused
    json.dump(result, sys.stdout, indent=1)
    print()


if __name__ == "__main__":
    main()
