#!/usr/bin/env python3
"""Records what dashd says of a wallet's coins, for `dashd-wallet`'s coin tests.

usage: capture.py DASHD DATADIR SEED STEPS > dashd-SEED.jsonl

DATADIR is new and empty. The wallet has the mnemonic of ../wl2a-keystore/capture.py. Each line is
a step: what happened (`do`), with whole transactions, and then what the RPCs say (`says`), as far
as it changed: null for an entry that is gone. Depths stop at 7. The steps are random; an equal
SEED gives equal ones but for the other wallet's keys. With an odd one the wallet avoids reuse, with
an even one it does not broadcast, so that some of its own payments wait outside the mempool.
"""

import hashlib
import json
import random
import sys
from decimal import Decimal
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent.parent / "wl2a-keystore"))
from capture import MNEMONIC, NOW, PASSPHRASE, Node, RpcError  # noqa: E402

DUST = 2_000
DEEP = 7
DENOMINATIONS = [1_000_010_000, 100_001_000, 10_000_100, 1_000_010, 100_001]
COLLATERALS = [10_000, 25_000, 40_000]
FEE = 1_000


def duffs(value):
    return int(round(Decimal(str(value)) * 10**8))


class Run:
    def __init__(self, node, seed, avoid_reuse):
        self.node = node
        self.rng = random.Random(seed)
        self.now = NOW
        # Only a wallet that avoids reuse takes this argument.
        self.reuse = [[False], [True]] if avoid_reuse else [[]]
        self.commits_too = not avoid_reuse
        self.committed = {}
        self.own = []
        self.outside = [node.call("getnewaddress", wallet="m") for _ in range(4)]
        self.sent = []
        self.spent_outside = set()

    def w(self, method, *params):
        return self.node.call(method, *params, wallet="w")

    def m(self, method, *params):
        return self.node.call(method, *params, wallet="m")

    # What the RPCs say.

    def says(self):
        self.node.call("syncwithvalidationinterfacequeue")
        listed = self.w("listunspent", 0, 9_999_999, [], True, {"minimumAmount": 0})
        safe = self.w("listunspent", 1, 100, [], False)
        mine = self.w("getbalances")["mine"]
        ledger = self.w("listsinceblock", "", 1, False, True)["transactions"]
        groups = self.w("listaddressgroupings")
        details = {}
        for txid in sorted({entry["txid"] for entry in ledger} | set(self.sent)):
            try:
                tx = self.w("gettransaction", txid)
            except RpcError:
                continue
            details[txid] = [
                min(tx["confirmations"], DEEP), tx.get("trusted"), duffs(tx["amount"]), duffs(tx.get("fee", 0)),
                sorted([one["vout"], one["category"], duffs(one["amount"])] for one in tx["details"]),
            ]
        return {
            "tip": self.node.call("getblockcount"),
            "mempool": sorted(self.node.call("getrawmempool")),
            "balances": {key: duffs(value) for key, value in mine.items()},
            "at_depth": [
                [depth, *reuse, duffs(self.w("getbalance", "*", depth, False, False, *reuse))]
                for depth in [1, 2, 6] for reuse in self.reuse
            ],
            "unspent": {
                f"{one['txid']}:{one['vout']}": [
                    duffs(one["amount"]), min(one["confirmations"], DEEP), one["spendable"],
                    one["solvable"], one["safe"], one.get("reused", False), one["coinjoin_rounds"],
                ] for one in listed
            },
            "safe": sorted(f"{one['txid']}:{one['vout']}" for one in safe),
            "locked": sorted(f"{one['txid']}:{one['vout']}" for one in self.w("listlockunspent")),
            "groups": sorted(sorted(entry[0] for entry in group) for group in groups),
            "group_balances": {entry[0]: duffs(entry[1]) for group in groups for entry in group},
            "txs": details,
        }

    # What happens.

    def address(self):
        kind = self.rng.choice(["address", "change"])
        if kind == "address":
            address = self.w("getnewaddress", "")
        else:
            address = self.w("getrawchangeaddress")
        self.own.append(address)
        return {kind: address}

    def value(self):
        rng = self.rng
        return rng.choice([
            lambda: rng.choice(DENOMINATIONS), lambda: rng.choice(DENOMINATIONS[2:]),
            lambda: rng.choice(COLLATERALS), lambda: rng.choice([1, DUST - 1, DUST, DUST + 1]),
            lambda: rng.randrange(20_000, 3 * 10**8), lambda: rng.randrange(20_000, 10**7),
        ])()

    def outputs(self, total, to_own):
        """Pays `total` less the fee, the rest of it to an address of the inputs' owner."""
        rng, outputs, left = self.rng, [], total - FEE
        for _ in range(rng.randrange(1, 5)):
            value = self.value()
            if value > left:
                break
            outputs.append((rng.choice(self.own if rng.random() < to_own else self.outside), value))
            left -= value
        if left > 0:
            outputs.append((rng.choice(self.own if to_own < 0.7 else self.outside), left))
        rng.shuffle(outputs)
        return outputs

    def transaction(self, inputs, outputs):
        """Made here, since `createrawtransaction` refuses an address twice."""
        raw = f"02000000{len(inputs):02x}"
        for txid, n in inputs:
            raw += bytes.fromhex(txid)[::-1].hex() + n.to_bytes(4, "little").hex() + "00ffffffff"
        raw += f"{len(outputs):02x}"
        for address, value in outputs:
            script = self.node.call("validateaddress", address)["scriptPubKey"]
            raw += value.to_bytes(8, "little").hex() + f"{len(script) // 2:02x}{script}"
        raw += "00000000"
        raw = self.w("signrawtransactionwithwallet", raw)["hex"]
        signed = self.m("signrawtransactionwithwallet", raw)
        assert signed["complete"], signed
        return signed["hex"]

    def outside_coin(self, value=None):
        """An unspent coin of the other wallet, of this value if it has one."""
        listed = [
            one for one in self.m("listunspent", 1)
            if (one["txid"], one["vout"]) not in self.spent_outside
        ]
        equal = [one for one in listed if duffs(one["amount"]) == value]
        listed = equal or [one for one in listed if one["amount"] > 100]
        one = self.rng.choice(sorted(listed, key=lambda one: (one["txid"], one["vout"])))
        self.spent_outside.add((one["txid"], one["vout"]))
        return one["txid"], one["vout"], duffs(one["amount"])

    def own_coins(self):
        listed = self.w("listunspent", 0, 9_999_999, [], True, {"minimumAmount": 0})
        listed = [one for one in listed if one["confirmations"] or self.in_mempool(one["txid"])]
        listed.sort(key=lambda one: (one["amount"], one["vout"]))
        # Small ones more often, so that denominations are mixed again.
        count = min(len(listed), self.rng.randrange(1, 4))
        picked = listed[:count] if self.rng.random() < 0.4 else self.rng.sample(listed, count)
        return [(one["txid"], one["vout"], duffs(one["amount"])) for one in picked]

    def in_mempool(self, txid):
        return txid in self.node.call("getrawmempool")

    def send(self, raw):
        txid = self.node.call("sendrawtransaction", raw, 0)
        self.sent.append(txid)
        return {"mempool": raw}

    def paid(self):
        txid, n, total = self.outside_coin()
        outputs = self.outputs(total, 0.8)
        if self.rng.random() < 0.3:
            outputs.append((self.rng.choice(self.own), self.rng.randrange(1, DUST + 1)))
        # What is left goes back.
        outputs = [out for out in outputs if out[1] < 10**9 + 10**5]
        left = total - FEE - sum(value for _, value in outputs)
        if left > 0:
            outputs.append((self.outside[0], left))
        return self.send(self.transaction([(txid, n)], outputs))

    def pays(self):
        inputs = self.own_coins()
        total = sum(one[2] for one in inputs)
        if total < 5 * FEE:
            return self.paid()
        return self.send(self.transaction([one[:2] for one in inputs], self.outputs(total, 0.5)))

    def mixes(self):
        """As a mixing session does: equal outputs for equal inputs, of two owners."""
        listed = self.w("listunspent", 0, 9_999_999, [], True)
        listed = [one for one in listed if duffs(one["amount"]) in DENOMINATIONS]
        listed.sort(key=lambda one: (one["txid"], one["vout"]))
        if not listed:
            return self.paid()
        most = max(listed, key=lambda one: one["coinjoin_rounds"])
        one = most if self.rng.random() < 0.7 else self.rng.choice(listed)
        value = duffs(one["amount"])
        other = self.outside_coin(value)
        inputs = [(one["txid"], one["vout"]), other[:2]]
        outputs = [(self.rng.choice(self.own), value), (self.outside[1], value)]
        left = other[2] - value
        if left == 0:
            pass
        elif self.rng.random() < 0.9:
            # Only denominations, as Core's rounds want it. The rest is the fee.
            for denomination in DENOMINATIONS:
                for _ in range(min(10, left // denomination)):
                    outputs.append((self.outside[0], denomination))
                    left -= denomination
        else:
            outputs.append((self.outside[2], left - FEE))
        return self.send(self.transaction(inputs, outputs))

    def commits(self):
        """The wallet's own payment, which nothing else hears of."""
        value = self.rng.randrange(20_000, 10**8)
        to = self.rng.choice(self.own + self.outside)
        options = {"change_address": self.rng.choice(self.own)}
        try:
            sent = self.w("send", {to: value / 10**8}, None, "unset", 1, options)
        except RpcError:
            return self.paid()
        txid = sent["txid"]
        self.committed[txid] = self.w("gettransaction", txid)["hex"]
        self.sent.append(txid)
        return {"commit": self.committed[txid]}

    def publishes(self):
        for txid in self.rng.sample(sorted(self.committed), len(self.committed)):
            if not self.in_mempool(txid):
                try:
                    self.node.call("sendrawtransaction", self.committed[txid], 0)
                    return {"mempool": self.committed[txid]}
                except RpcError:
                    pass
        return self.mines(1)

    def block(self, address, txs=None):
        self.now += self.rng.randrange(1, 400)
        self.node.call("setmocktime", self.now)
        if txs is None:
            [hash_] = self.node.call("generatetoaddress", 1, address)
        else:
            hash_ = self.node.call("generateblock", address, txs)["hash"]
        return [tx["hex"] for tx in self.node.call("getblock", hash_, 2)["tx"]]

    def mines(self, count=None):
        count = count or self.rng.randrange(1, 4)
        to = lambda: self.rng.choice(self.own) if self.rng.random() < 0.3 else self.outside[0]
        return {"blocks": [self.block(to()) for _ in range(count)]}

    def doubles(self):
        """A block has another spender of an input that the wallet has spent in the mempool."""
        pool = {txid for txid in self.node.call("getrawmempool") if txid in self.sent}
        pool = sorted(pool | self.committed.keys())
        if not pool:
            return self.pays()
        txid = self.rng.choice(pool)
        raw = self.committed.get(txid) or self.node.call("getrawtransaction", txid)
        tx = self.node.call("decoderawtransaction", raw)
        one = self.rng.choice(tx["vin"])
        spent = self.node.call("gettxout", one["txid"], one["vout"], False)
        if spent is None:
            return self.mines(1)
        total = duffs(spent["value"])
        if total < 5 * FEE:
            return self.mines(1)
        outputs = self.outputs(total, 0.3)
        try:
            raw = self.transaction([(one["txid"], one["vout"])], outputs)
        except AssertionError:
            return self.mines(1)
        self.sent.append(self.node.call("decoderawtransaction", raw)["txid"])
        return {"blocks": [self.block(self.outside[0], [raw])]}

    def reorganizes(self):
        depth = self.rng.randrange(1, 5)
        tip = self.node.call("getblockcount")
        self.node.call("invalidateblock", self.node.call("getblockhash", tip - depth + 1))
        blocks = []
        for _ in range(self.rng.randrange(0, 3)):
            pool = sorted(self.node.call("getrawmempool"))
            alone = [t for t in pool if not self.node.call("getmempoolentry", t)["depends"]]
            some = self.rng.sample(alone, self.rng.randrange(0, len(alone) + 1))
            blocks.append(self.block(self.outside[0], some))
        return {"reorg": depth, "blocks": blocks}

    def locks(self):
        locked = self.w("listlockunspent")
        if locked and self.rng.random() < 0.5:
            one = self.rng.choice(sorted(locked, key=lambda one: (one["txid"], one["vout"])))
            self.w("lockunspent", True, [one])
            return {"unlock": [one["txid"], one["vout"]]}
        listed = self.w("listunspent", 0)
        if not listed:
            return self.mines(1)
        one = self.rng.choice(sorted(listed, key=lambda one: (one["txid"], one["vout"])))
        stored = self.rng.random() < 0.5
        one = {"txid": one["txid"], "vout": one["vout"]}
        self.w("lockunspent", False, [one], stored)
        return {"lock": [one["txid"], one["vout"]], "stored": stored}

    def abandons(self):
        for txid in self.rng.sample(self.sent, len(self.sent)):
            try:
                self.w("abandontransaction", txid)
                return {"abandon": txid}
            except RpcError:
                pass
        return self.mines(1)

    def loads(self):
        self.w("unloadwallet")
        self.node.call("loadwallet", "w")
        return {"load": True}

    def step(self):
        actions = {
            self.address: 2, self.paid: 5, self.pays: 6, self.mixes: 10, self.mines: 6,
            self.doubles: 3, self.reorganizes: 2, self.locks: 2, self.abandons: 3, self.loads: 1,
        }
        if self.commits_too:
            actions |= {self.commits: 5, self.publishes: 2}
        return self.rng.choices(list(actions), list(actions.values()))[0]()


def changes(old, new):
    """What of `new` is not in `old`; the entries of a table one by one."""
    changed = {}
    for key, value in new.items():
        if isinstance(value, dict):
            before = old.get(key, {})
            value = {
                entry: value.get(entry) for entry in sorted(before.keys() | value.keys())
                if before.get(entry) != value.get(entry)
            }
            if value:
                changed[key] = value
        elif key not in old or old[key] != value:
            changed[key] = value
    return changed


def main():
    dashd, datadir, seed, steps = sys.argv[1:]
    seed = int(seed)
    # Every wallet made under `-mnemonic` has its keys, so the other one is made before.
    node = Node(dashd, datadir)
    node.create("m")
    node.stop()
    avoid_reuse = seed % 2 == 1
    node = Node(
        dashd, datadir, f"-mnemonic={MNEMONIC}", f"-mnemonicpassphrase={PASSPHRASE}",
        "-enablecoinjoin", f"-dustprotectionthreshold={DUST}", "-acceptnonstdtxn=1",
        "-minrelaytxfee=0", "-dustrelayfee=0", "-blockmintxfee=0",
        f"-walletbroadcast={int(avoid_reuse)}",
    )
    node.call("createwallet", "w", False, False, "", avoid_reuse, True, False)
    node.call("loadwallet", "m")
    run = Run(node, seed, avoid_reuse)
    print(json.dumps({
        "dashd": hashlib.sha256(Path(dashd).read_bytes()).hexdigest(),
        "avoid_reuse": avoid_reuse,
        "broadcast": avoid_reuse,
        "dust": DUST,
        "salt": node.call("coinjoinsalt", "get", wallet="w"),
    }))
    first = [run.address() for _ in range(8)]
    start = [run.block(run.outside[n % 2]) for n in range(140)]
    said = {}
    for n in range(int(steps) + 1):
        if n == 0:
            done = [*first, {"blocks": start}]
        elif n == int(steps) // 2:
            # The coinbases to the wallet mature.
            done = [run.mines(100)]
        else:
            done = [run.step()]
        says = run.says()
        line = {"do": done, "says": changes(said, says)}
        print(json.dumps(line, separators=(",", ":")), flush=True)
        said = says
    node.stop()


if __name__ == "__main__":
    main()
