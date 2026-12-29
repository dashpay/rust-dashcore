#!/usr/bin/env python3
"""compare.py <a.json> <b.json>: whether two runs of the suite ran the same tests with the same results."""

import json
import sys


def results(path):
    with open(path, encoding="utf-8") as file:
        report = json.load(file)
    print(path, {key: report["stats"][key] for key in ("tests", "passes", "failures", "pending")})
    return {test["fullTitle"]: kind for kind in ("passes", "failures", "pending") for test in report[kind]}


def main():
    a, b = (results(path) for path in sys.argv[1:3])
    differences = [name for name in sorted(a.keys() | b.keys()) if a.get(name) != b.get(name)]
    for name in differences:
        print(f"{name}: {a.get(name)} and {b.get(name)}")
    print(f"{len(differences)} differences")
    sys.exit(bool(differences) or not a)


if __name__ == "__main__":
    main()
