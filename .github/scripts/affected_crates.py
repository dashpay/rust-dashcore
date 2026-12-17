"""Prints the tested crates that files changed since a base commit affect, with their dependents."""

import json
import os
import subprocess
import sys


def affected(metadata, files, untested):
    """Returns the tested crates that hold one of `files` or depend on one that does.

    A file outside every crate can change any of them, so it affects every tested crate.
    """

    root = metadata["workspace_root"]

    # A crate in a nested folder matches no file, so its changes test every crate.
    crate_of_dir = {}

    for package in metadata["packages"]:
        crate_of_dir[os.path.relpath(os.path.dirname(package["manifest_path"]), root)] = package["name"]

    dependents = {name: [] for name in crate_of_dir.values()}

    for package in metadata["packages"]:
        for dependency in package["dependencies"]:
            if "path" in dependency and dependency["name"] in dependents:
                dependents[dependency["name"]].append(package["name"])

    crates = set()

    for file in files:
        if file.endswith(".md"):
            continue

        top_dir = file.split("/")[0]

        if top_dir not in crate_of_dir:
            crates = set(crate_of_dir.values())
            break

        crates.add(crate_of_dir[top_dir])

    pending = list(crates)

    while pending:
        crate = pending.pop()

        for dependent in dependents[crate]:
            if dependent not in crates:
                crates.add(dependent)
                pending.append(dependent)

    return sorted(crates - set(untested))


def main():
    base, *untested = sys.argv[1:]
    diff = subprocess.run(["git", "diff", "--name-only", base, "HEAD"], check=True, capture_output=True, text=True)
    cargo = subprocess.run(["cargo", "metadata", "--no-deps", "--format-version", "1"], check=True,
                           capture_output=True, text=True)
    print(*affected(json.loads(cargo.stdout), diff.stdout.split(), untested))


if __name__ == "__main__":
    main()
