#!/usr/bin/env python3
"""Capture the transactions Dash Core's mixing client makes for itself, for
`dash-coinjoin/tests/client_manager.rs`.

Each case starts dashd on regtest without masternodes, pays a fresh wallet the
case's coins and starts mixing. With nobody to mix with, the client only splits
its funds: `CreateDenominated` and `MakeCollateralAmounts`. The script records
the wallet's unlocked coins before each step, by address, and the amounts of the
transaction one pass of the client made, or null when it made none. Equal
entries are written once with their count.

Usage: capture.py DASHD_BIN_DIR WORK_DIR OUT.json
"""

import json
import subprocess
import sys
import time
from decimal import Decimal
from pathlib import Path

COIN = 100_000_000
# A pass runs 5 to 15 seconds after the previous one; loaded machines run late.
PASS_TIMEOUT = 120
# What a pass logs first, and how long to let it finish.
PASS_LINE = "Checking threshold - used:"
PASS_SECONDS = 3
RPC_PORT = 29_871

# name, client options, coins as (address index, duffs), steps
CASES = [
    ("one_large_coin", {}, [(0, 60 * COIN)], 3),
    ("large_target", {}, [(0, 1500 * COIN)], 3),
    ("target_two", {"coinjoinamount": 2}, [(0, 5 * COIN)], 2),
    ("target_two_exact", {"coinjoinamount": 2}, [(0, 2 * COIN)], 2),
    ("small_goal", {"coinjoinamount": 40, "coinjoindenomsgoal": 10}, [(0, 100 * COIN)], 2),
    ("hard_cap", {"coinjoindenomsgoal": 10, "coinjoindenomshardcap": 12}, [(0, 77 * COIN)], 3),
    ("several_addresses", {}, [(0, COIN), (1, 3 * COIN), (2, COIN // 2), (1, COIN // 7)], 4),
    ("denominated_coins", {}, [(0, 10_000_100), (1, 100_001_000), (2, 30_000_000)], 3),
    ("smallest_split", {}, [(0, 160_000)], 3),
    ("too_little", {}, [(0, 140_000)], 1),
    ("collateral_from_rest", {}, [(0, 145_000)], 2),
    ("collateral_two_equal", {}, [(0, 145_000), (1, 9_000), (1, 9_000), (1, 9_000)], 2),
    ("collateral_one", {}, [(0, 145_000), (1, 9_000), (1, 9_000)], 2),
    ("collateral_tiny_skipped", {}, [(0, 145_000), (1, 5_000), (1, 5_000)], 2),
    ("collateral_from_denomination", {}, [(0, 100_001), (1, 100_001)], 2),
    ("collateral_rest_denominated", {}, [(0, 100_001 + 40_000 + 225)], 2),
]


class Node:
    def __init__(self, bin_dir, datadir, options):
        self.bin_dir, self.datadir = bin_dir, datadir
        args = [f"-{k}={v}" for k, v in options.items()]
        self.process = subprocess.Popen(
            [
                bin_dir / "dashd", f"-datadir={datadir}", "-regtest", "-server", "-listen=0",
                f"-rpcport={RPC_PORT}", "-keypool=200", "-createwalletbackups=10",
                "-fallbackfee=0.00001", "-printtoconsole=0", "-debug=coinjoin", *args,
            ],
        )
        self.rpc("-rpcwait", "getblockcount")

    def rpc(self, *args, wallet=None):
        command = [
            self.bin_dir / "dash-cli", f"-datadir={self.datadir}", "-regtest",
            f"-rpcport={RPC_PORT}",
        ]
        if wallet is not None:
            command.append(f"-rpcwallet={wallet}")
        command += [a if isinstance(a, str) else json.dumps(a) for a in args]
        out = subprocess.run(command, check=True, capture_output=True, text=True).stdout.strip()
        try:
            return json.loads(out, parse_float=Decimal)
        except json.JSONDecodeError:
            return out

    def finish_sync(self):
        while not self.rpc("mnsync", "status")["IsSynced"]:
            self.rpc("mnsync", "next")

    def stop(self):
        self.rpc("stop")
        self.process.wait(timeout=120)


def duffs(value):
    return int(value * COIN)


def counted(values):
    counts = {}
    for value in sorted(values):
        key = json.dumps(value)
        counts[key] = counts.get(key, 0) + 1
    return [[json.loads(key), count] for key, count in counts.items()]


def coins_by_address(node, wallet):
    addresses = {}
    for coin in node.rpc("listunspent", wallet=wallet):
        addresses.setdefault(coin["address"], []).append(duffs(coin["amount"]))
    return counted(sorted(amounts) for amounts in addresses.values())


def funding_tx(node, wallet, txid):
    tx = node.rpc("gettransaction", txid, "true", "true", wallet=wallet)["decoded"]
    inputs = []
    for txin in tx["vin"]:
        previous = node.rpc("gettransaction", txin["txid"], "true", "true", wallet=wallet)
        inputs.append(duffs(previous["decoded"]["vout"][txin["vout"]]["value"]))
    outputs = [duffs(o["value"]) for o in tx["vout"]]
    return {"inputs": counted(inputs), "outputs": counted(outputs), "size": tx["size"]}


def wallet_txids(node, wallet):
    # Not listtransactions, which leaves out payments to the wallet's own new addresses.
    return {coin["txid"] for coin in node.rpc("listunspent", "0", wallet=wallet)}


def run_step(node, wallet):
    coins = coins_by_address(node, wallet)
    before = wallet_txids(node, wallet)
    log = (node.datadir / "regtest/debug.log").open()
    node.rpc("coinjoin", "start", wallet=wallet)
    log.seek(0, 2)
    deadline = time.monotonic() + PASS_TIMEOUT
    while PASS_LINE not in log.read():
        assert time.monotonic() < deadline, "no mixing pass"
        time.sleep(0.2)
    time.sleep(PASS_SECONDS)
    node.rpc("coinjoin", "stop", wallet=wallet)
    node.rpc("coinjoin", "reset", wallet=wallet)
    new = wallet_txids(node, wallet) - before
    assert len(new) <= 1, new
    return {"coins": coins, "made": funding_tx(node, wallet, new.pop()) if new else None}


def run_case(bin_dir, datadir, name, options, coins, steps):
    node = Node(bin_dir, datadir, options)
    try:
        if "miner" not in node.rpc("listwallets"):
            node.rpc("loadwallet" if (datadir / "regtest/wallets/miner").exists() else
                     "createwallet", "miner")
        miner = node.rpc("getnewaddress", wallet="miner")
        missing = 140 - node.rpc("getblockcount")
        node.rpc("generatetoaddress", max(missing, 1), miner)
        node.finish_sync()
        node.rpc("createwallet", name)
        paid = {}
        for index, amount in coins:
            if index not in paid:
                paid[index] = node.rpc("getnewaddress", wallet=name)
            text = f"{amount // COIN}.{amount % COIN:08}"
            node.rpc("sendtoaddress", paid[index], text, wallet="miner")
        rows = []
        for _ in range(steps):
            node.rpc("generatetoaddress", 1, miner)
            rows.append(run_step(node, name))
        info = node.rpc("getcoinjoininfo", wallet=name)
        node.rpc("unloadwallet", name)
        return {
            "name": name,
            "amount": info["max_amount"],
            "denoms_goal": info["denoms_goal"],
            "denoms_hard_cap": info["denoms_hardcap"],
            "steps": rows,
        }
    finally:
        node.stop()


def main():
    bin_dir, work, out = Path(sys.argv[1]), Path(sys.argv[2]), Path(sys.argv[3])
    datadir = work / "datadir"
    datadir.mkdir(parents=True, mode=0o700)
    version = subprocess.run([bin_dir / "dashd", "-version"], check=True, capture_output=True,
                             text=True).stdout.splitlines()[0]
    cases = []
    for case in CASES:
        row = run_case(bin_dir, datadir, *case)
        print(case[0], json.dumps(row["steps"]), flush=True)
        cases.append(row)
    lines = ",\n".join("    " + json.dumps(c) for c in cases)
    out.write_text(f'{{\n  "dashd": {json.dumps(version)},\n  "cases": [\n{lines}\n  ]\n}}\n')


if __name__ == "__main__":
    main()
