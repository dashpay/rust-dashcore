#!/usr/bin/env python3
"""glibc.py ELF MAX: the newest glibc version an ELF file asks for; exit 1 if it is over MAX, or if
the file loads a library other than glibc's own."""

import re
import subprocess
import sys

GLIBC = {"libc.so.6", "libm.so.6", "libdl.so.2", "libpthread.so.0", "librt.so.1", "libutil.so.1"}


def readelf(option, path):
    return subprocess.run(["readelf", option, path], check=True, capture_output=True, text=True).stdout


def main():
    path, limit = sys.argv[1:]
    needed = set(re.findall(r"\(NEEDED\)\s+Shared library: \[(.+?)\]", readelf("-dW", path)))
    foreign = {n for n in needed - GLIBC if not n.startswith("ld-linux")}
    if foreign:
        sys.exit(f"{path} loads {', '.join(sorted(foreign))}")
    versions = re.findall(r"GLIBC_(\d+(?:\.\d+)+)", readelf("-VW", path))
    newest = max(versions, key=key)
    if key(newest) > key(limit):
        sys.exit(f"{path} asks for glibc {newest}, over {limit}")
    print(f"glibc {newest}, {' '.join(sorted(needed))}")


def key(version):
    return [int(part) for part in version.split(".")]


main()
