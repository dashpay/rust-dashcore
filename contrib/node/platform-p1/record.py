#!/usr/bin/env python3
"""Platform's P-1 calls to Core: records a node's replies, or checks a node against a recording.

    record.py --rpc 127.0.0.1:19998 --cookie <datadir>/testnet3/.cookie --out testnet.jsonl
    record.py --rpc 127.0.0.1:19998 --cookie <datadir>/testnet3/.cookie --check testnet.jsonl

The calls are the ones Drive, rs-dapi and Tenderdash send (PRD 5.3; read again at dashpay/platform
e6fba41a54), at HEIGHT and the blocks before it, so a recording can be repeated. Only the commands in READ_ONLY are ever sent: the node signs,
submits and relays nothing. The node needs `-txindex` (Core's default) and, as dashmate sets it,
`-deprecatedrpc=service`, and must be past HEIGHT.

A reply about a fixed block is kept as sent, but for `confirmations`, which counts from the tip, and
the order of `protx listdiff`'s `updatedMNs`, which Core draws at each start, and `protx info`'s
`metaInfo`, which is about the node's own connections. Of a reply about the
node or its tip only the shape is kept, its keys in order and its types: no address, path or peer.

`--local TXHEX` is for a regtest node of your own only (rdashd/tests/platform_calls.rs). It adds the
calls that change a node or need a masternode, TXHEX being a transaction the node will accept, and
keeps the replies about the tip whole, which there is always the same. `--users PASSWORD` sends the
calls as dashmate's RPC user `dashmate`, then one of each command as each of its other users, and
records only the HTTP status of those: 403 for a command outside the user's whitelist.
"""

import argparse
import base64
import hashlib
import http.client
import json
import re
import sys
from pathlib import Path

HEIGHT = 1_610_000
# The blocks before HEIGHT whose special transactions are asked for.
WINDOW = 60
# LLMQ_50_60 signs testnet's ChainLocks, LLMQ_25_67 Platform's requests.
CHAINLOCKS, PLATFORM = 1, 6

READ_ONLY = {
    "estimatesmartfee", "getassetunlockstatuses", "getbestchainlock", "getblock", "getblockchaininfo",
    "getblockcount", "getblockhash", "getblockheader", "getdeploymentinfo", "getnetworkinfo",
    "getpeerinfo", "getrawmempool",
    "getrawtransaction", "getspecialtxes", "masternode count", "masternode list", "masternode status",
    "mnsync status", "protx diff", "protx info", "protx listdiff", "quorum dkginfo", "quorum info",
    "quorum listextended", "quorum verify", "verifychainlock",
}
# What `--local` adds.
LOCAL = {"ping", "quorum dkgstatus", "quorum platformsign", "sendrawtransaction", "submitchainlock"}
FAMILIES = {"masternode", "mnsync", "protx", "quorum"}
USERS = ("quorum_list", "dapi", "drive_consensus", "drive_check_tx", "tenderdash")


def command(method, params):
    return f"{method} {params[0]}" if method in FAMILIES else method


class Node:
    def __init__(self, address, auth, local):
        host, port = address.rsplit(":", 1)
        self.http = http.client.HTTPConnection(host, int(port), timeout=600)
        self.auth = auth
        self.allowed = READ_ONLY | LOCAL if local else READ_ONLY

    def call(self, method, params, auth=None):
        name = command(method, params)
        if name not in self.allowed:
            raise SystemExit(f"{name} is not a call of the list")
        body = json.dumps({"method": method, "params": params, "id": 1})
        basic = base64.b64encode((auth or self.auth).encode()).decode()
        self.http.request("POST", "/", body, {"Authorization": f"Basic {basic}"})
        reply = self.http.getresponse()
        text = reply.read().decode()
        if reply.status not in (200, 403, 404, 500):
            raise SystemExit(f"{name}: HTTP {reply.status}")
        return f"{reply.status} {text.strip()}"


def result(reply):
    value = json.loads(reply.split(" ", 1)[1])
    if value["error"]:
        raise SystemExit(f"the recording needs this reply: {value['error']}")
    return value["result"]


def shape(value):
    """The keys and types of `value`. A list is every shape its items have, objects merged into one,
    as which fields an entry has can depend on the peer or masternode it is about."""
    if isinstance(value, dict):
        # `getpeerinfo` counts by message type, a key for each type a peer has sent so far.
        return {k: "object" if k.endswith("_per_msg") else shape(v) for k, v in value.items()}
    if isinstance(value, list):
        merged = {}
        for item in value:
            if isinstance(item, dict):
                for key, field in shape(item).items():
                    merged.setdefault(key, set()).add(json.dumps(field))
        kinds = sorted({json.dumps(shape(v)) for v in value if not isinstance(v, dict)})
        return kinds + ([{key: sorted(merged[key]) for key in sorted(merged)}] if merged else [])
    if isinstance(value, bool) or value is None:
        return str(type(value).__name__)
    return "number" if isinstance(value, (int, float)) else "string"


def fixed(method, params, reply):
    if method == "protx" and params[0] in ("info", "listdiff"):
        status, text = reply.split(" ", 1)
        value = json.loads(text)
        if value["result"] and params[0] == "listdiff":
            value["result"]["updatedMNs"].sort(key=json.dumps)
        elif value["result"]:
            value["result"]["metaInfo"] = shape(value["result"]["metaInfo"])
        reply = f"{status} {json.dumps(value, separators=(',', ':'))}"
    return re.sub(r'"confirmations":\d+', '"confirmations":"*"', reply)


def live(reply):
    status, text = reply.split(" ", 1)
    value = json.loads(text)
    return f"{status} {text}" if value["error"] else f"{status} {json.dumps(shape(value['result']))}"


def request_id(height):
    """The signing request of the ChainLock at `height`."""
    # Core: chainlock/clsig.cpp GenSigRequestId
    data = b"\x05clsig" + height.to_bytes(4, "little")
    return hashlib.sha256(hashlib.sha256(data).digest()).digest()[::-1].hex()


def calls(node, height, window, chainlocks, platform, local):
    """Each call as (kind, method, params); later calls are built from the node's own replies."""
    def ask(method, *params):
        return result(node.call(method, list(params)))

    top = ask("getblockhash", height)
    earlier = ask("getblockhash", height - window)
    yield "fixed", "getblockhash", [height]
    for verbose in (False, True):
        yield "fixed", "getblockheader", [top, verbose]
    for verbosity in (0, 1, 2):
        yield "fixed", "getblock", [top, verbosity]

    unlocks = []
    for h in range(height - window + 1, height + 1):
        block = ask("getblockhash", h)
        yield "fixed", "getspecialtxes", [block, 5, 1, 0, 1]
        for kind in (8, 9):
            yield "fixed", "getspecialtxes", [block, kind, 100, 0, 2]
            for txid in ask("getspecialtxes", block, kind, 100, 0, 0):
                for verbose in (False, True):
                    yield "fixed", "getrawtransaction", [txid, verbose]
                if kind == 9:
                    tx = ask("getrawtransaction", txid, True)
                    unlocks.append(str(tx["assetUnlockTx"]["index"]))
    # Indexes the chain has unlocked, and one it never will.
    yield "fixed", "getassetunlockstatuses", [unlocks[:50] + [str(2**63)], height]

    # The ChainLock the block at `height` carries.
    coinbase = ask("getblock", top, 2)["tx"][0]["cbTx"]
    locked = height - coinbase["bestCLHeightDiff"] - 1
    signature, locked_hash = coinbase["bestCLSignature"], ask("getblockhash", locked)
    lock = locked > 0 and int(signature, 16)
    if lock:
        yield "fixed", "verifychainlock", [locked_hash, signature, locked]
        yield "fixed", "verifychainlock", [top, signature, locked]
        for message in (locked_hash, top):
            args = [chainlocks, request_id(locked), message, signature, "", locked]
            yield "fixed", "quorum", ["verify", *args]

    yield "fixed", "protx", ["listdiff", height - window, height]
    # Drive's first list, and the state it looks up of a masternode whose keys have changed.
    yield "fixed", "protx", ["listdiff", 1, height]
    added = ask("protx", "listdiff", 1, height)["addedMNs"]
    for hash_ in sorted(entry["proTxHash"] for entry in added)[:3]:
        ask("protx", "info", hash_, top)
        yield "fixed", "protx", ["info", hash_, top]
    yield "fixed", "protx", ["diff", earlier, top]
    yield "fixed", "protx", ["diff", height - window, height, True]
    yield "fixed", "quorum", ["listextended", height]
    for kind in (chainlocks, platform):
        for entry in ask("quorum", "listextended", height).get(
            {1: "llmq_50_60", 6: "llmq_25_67", 100: "llmq_test", 106: "llmq_test_platform"}[kind], []
        )[:3]:
            yield "fixed", "quorum", ["info", kind, next(iter(entry))]

    # The errors Platform handles.
    unknown = "11" * 32
    yield "fixed", "getblockhash", [2**31 - 1]
    yield "fixed", "getblock", [unknown, 2]
    yield "fixed", "getblockheader", [unknown, True]
    yield "fixed", "getrawtransaction", [unknown, True]
    yield "fixed", "getspecialtxes", [unknown, 5, 1, 0, 1]
    yield "fixed", "quorum", ["info", platform, unknown]
    yield "fixed", "protx", ["info", unknown, top]
    yield "fixed", "verifychainlock", [unknown, "00" * 96, height]

    if local:
        # Drive submits the ChainLock Platform agreed on and relays withdrawals; a tip the
        # transaction does not move, so that the calls after it are still about `height`.
        if lock:
            yield "fixed", "submitchainlock", [locked_hash, signature, locked]
            yield "fixed", "submitchainlock", [top, signature, locked]
        yield "fixed", "submitchainlock", [unknown, "00" * 96, height]
        yield "fixed", "sendrawtransaction", [local]
        yield "fixed", "sendrawtransaction", [local]
        yield "fixed", "sendrawtransaction", [ask("getblock", top, 2)["tx"][0]["hex"]]
        yield "fixed", "sendrawtransaction", [local[:-2]]
        yield "fixed", "quorum", ["platformsign", unknown, unknown, unknown]
        yield "fixed", "quorum", ["platformsign", unknown, unknown]
        yield "live", "quorum", ["dkgstatus"]
        yield "fixed", "ping", []
        for entry in list(ask("masternode", "list", "json").values())[:3]:
            yield "fixed", "masternode", ["list", "json", entry["proTxHash"]]

    of_the_tip = "fixed" if local else "live"
    for method, params in [
        ("getblockcount", []), ("getbestchainlock", []), ("getrawmempool", []),
        ("masternode", ["count"]), ("masternode", ["list", "json"]), ("quorum", ["dkginfo"]),
        ("getdeploymentinfo", []), ("quorum", ["listextended"]), ("quorum", ["listextended", None]),
    ]:
        yield of_the_tip, method, params
    for method, params in [
        ("getblockchaininfo", []), ("getnetworkinfo", []), ("getpeerinfo", []), ("estimatesmartfee", [6]),
        ("mnsync", ["status"]), ("masternode", ["status"]),
    ]:
        yield "live", method, params


def answer(node, row, password):
    kind, method, params = row["kind"], row["method"], row["params"]
    if "user" in row:
        return node.call(method, params, f"{row['user']}:{password}").split(" ", 1)[0]
    reply = node.call(method, params)
    if kind == "fixed":
        return fixed(method, params or [None], reply)
    if (method, params) == ("masternode", ["list", "json"]):
        # Keyed by collateral: the entries' shapes, not one per masternode.
        reply = f"200 {json.dumps({'error': None, 'result': list(result(reply).values())})}"
    if method == "quorum" and params[0] == "listextended" and reply.startswith("200 "):
        # Keyed by quorum hash: likewise the entries of each type.
        types = {
            name: [entry for quorum in quorums for entry in quorum.values()]
            for name, quorums in result(reply).items()
        }
        reply = f"200 {json.dumps({'error': None, 'result': types})}"
    return live(reply)


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--rpc", required=True, help="host:port")
    parser.add_argument("--cookie", type=Path, help="the node's .cookie")
    parser.add_argument("--auth", help="user:password, in place of --cookie")
    parser.add_argument("--height", type=int, default=HEIGHT)
    parser.add_argument("--window", type=int, default=WINDOW, help="blocks before the height")
    parser.add_argument("--local", metavar="TXHEX", help="your own regtest node (see above)")
    parser.add_argument("--users", metavar="PASSWORD", help="dashmate's users' password (see above)")
    parser.add_argument("--llmq", type=int, nargs=2, default=(CHAINLOCKS, PLATFORM), metavar=("CL", "PLATFORM"))
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--out", type=Path)
    mode.add_argument("--check", type=Path)
    args = parser.parse_args()
    auth = f"dashmate:{args.users}" if args.users else args.auth or args.cookie.read_text()
    node = Node(args.rpc, auth, args.local)

    if args.out:
        rows, commands = [], {}
        for kind, method, params in calls(node, args.height, args.window, *args.llmq, args.local):
            row = {"kind": kind, "method": method, "params": params}
            rows.append(row | {"reply": answer(node, row, args.users)})
            commands.setdefault(command(method, params), row)
        for user in USERS if args.users else ():
            for row in commands.values():
                row = row | {"user": user}
                rows.append(row | {"reply": answer(node, row, args.users)})
        args.out.write_text("".join(json.dumps(row) + "\n" for row in rows))
        print(f"{len(rows)} calls recorded at height {args.height}")
        return 0

    differ = 0
    rows = [json.loads(line) for line in args.check.read_text().splitlines()]
    for row in rows:
        got = answer(node, row, args.users)
        if got != row["reply"]:
            differ += 1
            at = next((i for i, (a, b) in enumerate(zip(got, row["reply"])) if a != b), min(len(got), len(row["reply"])))
            print(f"{row.get('user', '')} {row['method']} {json.dumps(row['params'])[:120]}\n  recorded {row['reply'][max(0, at - 60):at + 120]}\n"
                  f"  node     {got[max(0, at - 60):at + 120]}")
    print(f"{len(rows)} calls checked, {differ} differ")
    return 1 if differ else 0


if __name__ == "__main__":
    sys.exit(main())
