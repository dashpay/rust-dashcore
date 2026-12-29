#!/usr/bin/env python3
# Copyright (c) 2026 The Dash Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""Compare what dashj saw through two peers: compare.py <dashd's client.json> <rdashd's client.json>.

Exit code 0 when both runs have the same steps and the client had the same state after each.
"""
import json
import sys
from pathlib import Path


def main():
    ours, theirs = (json.loads(Path(path).read_text(encoding="utf-8")) for path in sys.argv[1:3])
    if [step["step"] for step in ours] != [step["step"] for step in theirs]:
        sys.exit(f"other steps: {len(ours)} and {len(theirs)}")
    found = 0
    for a, b in zip(ours, theirs):
        for key in sorted(a.keys() | b.keys()):
            if a.get(key) != b.get(key):
                found += 1
                print(f"{a['step']}: {key}\n  {a.get(key)}\n  {b.get(key)}")
    print(f"{len(ours)} steps, {found} differences")
    sys.exit(bool(found))


if __name__ == "__main__":
    main()
