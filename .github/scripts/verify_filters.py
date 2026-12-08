#!/usr/bin/env python3
"""Check that each tested crate has a path filter in rust.yml covering it and the crates it depends on.

Usage: verify_filters.py <tested crate>...
"""

import json
import subprocess
import sys
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parents[2]
WORKFLOW = ROOT / ".github" / "workflows" / "rust.yml"


def flatten(globs):
    return [globs] if isinstance(globs, str) else [glob for item in globs for glob in flatten(item)]


def main() -> int:
    tested = sorted(sys.argv[1:])
    metadata = subprocess.run(
        ["cargo", "metadata", "--no-deps", "--format-version", "1"],
        capture_output=True,
        text=True,
        check=True,
        cwd=ROOT,
    )
    packages = json.loads(metadata.stdout)["packages"]
    dir_of = {p["name"]: Path(p["manifest_path"]).parent.relative_to(ROOT).as_posix() for p in packages}
    deps = {p["name"]: [d["name"] for d in p["dependencies"] if d.get("path")] for p in packages}
    steps = yaml.safe_load(WORKFLOW.read_text())["jobs"]["changes"]["steps"]
    filters = yaml.safe_load(next(s["with"]["filters"] for s in steps if s.get("id") == "crates"))

    failed = False
    if sorted(filters) != tested:
        print(
            f"::error::The crate filters in rust.yml {sorted(filters)} do not match the tested crates {tested}. "
            "Add a filter, or add the crate to `untested_crates` in mod.just."
        )
        failed = True
    for crate in sorted(set(filters) & set(tested)):
        seen, stack = set(), [crate]
        while stack:
            name = stack.pop()
            if name not in seen:
                seen.add(name)
                stack.extend(deps[name])
        globs = flatten(filters[crate])
        missing = sorted(dir_of[name] for name in seen if f"{dir_of[name]}/**/!(*.md)" not in globs)
        if missing:
            print(f"::error::The {crate} filter in rust.yml misses {missing}.")
            failed = True
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
