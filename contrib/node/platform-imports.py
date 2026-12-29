#!/usr/bin/env python3
"""Write dash/tests/platform_imports.rs: every `dashcore` item Platform's crates name.

    contrib/node/platform-imports.py ~/workspace/platform origin/v5.2-dev

Reads `packages/` of a dashpay/platform clone at a revision. An item is a path up to its first
type, trait, constant or function; what is behind it (methods, variants, derives) is not checked.
Names that arrive by a glob, through a renamed module or from another crate that re-exports them
are missed. Prints the items left out in SKIP, with the reason.
"""

import re
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
OUT = ROOT / "dash/tests/platform_imports.rs"
# Items left out: path -> why.
SKIP: dict[str, str] = {}


def git(repo, *args):
    return subprocess.run(["git", "-C", repo, *args], capture_output=True, text=True, check=True).stdout


def split(items):
    """The parts of a `use` group at its top-level commas."""
    depth, part, parts = 0, "", []
    for c in items:
        depth += (c == "{") - (c == "}")
        if c == "," and depth == 0:
            parts.append(part)
            part = ""
        else:
            part += c
    return [p.strip() for p in [*parts, part] if p.strip()]


def expand(prefix, tree):
    """The paths of a `use` tree."""
    start = tree.find("{")
    if start < 0:
        return [(prefix + tree).split(" as ")[0].strip()]
    prefix += tree[:start].strip()
    return [p for t in split(tree[start + 1 : tree.rindex("}")]) for p in expand(prefix, t)]


def item(path):
    """`path` after `dashcore::`, up to its first capitalized segment; None if it names no item."""
    # Platform's own module `serialization::dashcore` is not this crate.
    found = re.search(r"(?:^|(?<!serialization)::)dashcore::(.+)$", path)
    if not found or "$" in path:
        return None
    segments = []
    for segment in found.group(1).replace(" ", "").split("::"):
        if segment in ("self", "*", ""):
            break
        segments.append(segment)
        if segment[0].isupper():
            break
    return "::".join(segments) or None


def items(source):
    source = re.sub(r"(?<!:)//[^\n]*", "", source)
    uses = re.findall(r"\buse\s+([^;]+);", source)
    paths = [p for u in uses for p in expand("", re.sub(r"\s+", " ", u))]
    rest = re.sub(r"\buse\s+[^;]+;", "", source)
    paths += re.findall(r"(?:\w+::)*\bdashcore::\w+(?:::\w+)*", rest)
    return {i for i in map(item, paths) if i}


def main():
    repo, rev = sys.argv[1:3]
    commit = git(repo, "rev-parse", "--short=10", rev).strip()
    files = git(repo, "grep", "-lE", r"\bdashcore\b", rev, "--", "packages/**/*.rs").splitlines()
    found = items(git(repo, "show", *files))
    # A module is covered by the items in it.
    found = {i for i in found if not any(o.startswith(i + "::") for o in found)}
    for path in sorted(found & SKIP.keys()):
        print(f"skipped {path}: {SKIP[path]}")
    lines = "".join(f"use dashcore::{i} as _;\n" for i in sorted(found - SKIP.keys()))
    OUT.write_text(
        f"""//! Every `dashcore` item that Platform's crates name still exists, under the features Platform
//! turns on. Compiling is the test.
//!
//! `contrib/node/platform-imports.py` wrote this from dashpay/platform {commit}.

#![allow(unused_imports)]

{lines}"""
    )
    subprocess.run(["rustfmt", "--edition", "2024", OUT], check=True)
    print(f"{len(found - SKIP.keys())} items from {len(files)} files")


main()
