#!/usr/bin/env python3
"""Collect the source report a fast Dash Core datadir import checks its result against.

Run it against the node to import from, just before stopping it:

    python3 source-report.py --out report.json -- dash-cli -datadir=/path/to/core

Everything after `--` is the dash-cli command to use. The script turns the node's network
activity off first, so its last block stays the one reported, and asks each RPC in turn. Pass
--stop to stop the node afterwards; without it the network stays off until you turn it on with
`dash-cli setnetworkactive true`, and a report is useless once the node connects another block.
"""

import argparse
import json
import os
import subprocess
import sys

FORMAT = "dash-core-source-report"
VERSION = 2
# What `protx list` adds to a masternode from the node's wallet, peers and transaction index. The import
# does not read it.
NODE_FIELDS = ("confirmations", "wallet", "metaInfo", "collateralAddress")


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--out", required=True, help="the report file; it must not exist")
    parser.add_argument("--stop", action="store_true", help="stop the node once the report is written")
    parser.add_argument("cli", nargs="+", help="the dash-cli command")
    args = parser.parse_args()

    def cli(*command):
        run = subprocess.run([*args.cli, *command], stdout=subprocess.PIPE, text=True)
        if run.returncode != 0:
            sys.exit(f"dash-cli {' '.join(command)} failed")
        return run.stdout

    def rpc(*command):
        return json.loads(cli(*command))

    if os.path.lexists(args.out):
        sys.exit(f"{args.out} exists")
    cli("setnetworkactive", "false")
    report = {"format": FORMAT, "version": VERSION}
    report["getnetworkinfo"] = rpc("getnetworkinfo")
    # The scan of the chainstate, not the coinstats index's totals.
    report["gettxoutsetinfo"] = rpc("-named", "gettxoutsetinfo", "hash_type=muhash", "use_index=false")
    report["getblockchaininfo"] = rpc("getblockchaininfo")
    # No list has a height before the first block.
    masternodes = rpc("protx", "list", "registered", "true") if report["getblockchaininfo"]["blocks"] else []
    report["protx list"] = [{k: v for k, v in mn.items() if k not in NODE_FIELDS} for mn in masternodes]
    # After the last section: each is of the block that gettxoutsetinfo reports.
    tips = (report["getblockchaininfo"]["bestblockhash"], cli("getbestblockhash").strip())
    if tips != (report["gettxoutsetinfo"]["bestblock"],) * 2:
        sys.exit("the node connected a block during the report; run it again")
    out = os.open(args.out, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(out, "w") as f:
        json.dump(report, f, indent=1)
        f.write("\n")
        f.flush()
        os.fsync(f.fileno())
    if args.stop:
        cli("stop")


if __name__ == "__main__":
    main()
