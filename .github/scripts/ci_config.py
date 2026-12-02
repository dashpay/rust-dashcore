#!/usr/bin/env python3

import argparse
import importlib.util
import json
import os
import subprocess
import sys
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parents[2]
# Absolute, as cargo runs each crate's tests from that crate's directory
DASHD_TEST_RETAIN_DIR = ROOT / "target" / "dashd-test-logs"
DASHD_CRATES = {"dash-spv", "dashcore-rpc"}
WORKFLOW_FILE = ROOT / ".github" / "workflows" / "rust.yml"


def load_yaml(path: Path):
    try:
        with open(path) as f:
            return yaml.safe_load(f) or {}
    except FileNotFoundError:
        github_error(f"Configuration file not found: {path}")
        sys.exit(1)
    except yaml.YAMLError as e:
        github_error(f"Invalid YAML in {path}: {e}")
        sys.exit(1)


def github_error(msg: str):
    print(f"::error::{msg}")


def github_output(name: str, value: str):
    output_file = os.environ.get("GITHUB_OUTPUT")
    if output_file:
        with open(output_file, "a") as f:
            f.write(f"{name}={value}\n")


def workspace_packages():
    metadata = subprocess.run(
        ["cargo", "metadata", "--no-deps", "--format-version", "1"],
        capture_output=True,
        text=True,
        check=True,
    )
    return json.loads(metadata.stdout)["packages"]


def tested_crates(groups_file: Path):
    crates = {pkg["name"] for pkg in workspace_packages()}
    excluded = set(load_yaml(groups_file).get("excluded") or [])
    return sorted(crates - excluded)


def crate_dirs():
    """Map each workspace crate to its directory and those of every crate it depends on."""
    packages = workspace_packages()
    dir_of = {pkg["name"]: Path(pkg["manifest_path"]).parent.relative_to(ROOT) for pkg in packages}
    path_deps = {
        pkg["name"]: {dep["name"] for dep in pkg["dependencies"] if dep.get("path")}
        for pkg in packages
    }
    closure = {}
    for name in dir_of:
        seen, stack = set(), [name]
        while stack:
            crate = stack.pop()
            if crate in seen or crate not in dir_of:
                continue
            seen.add(crate)
            stack.extend(path_deps[crate])
        closure[name] = {dir_of[crate].as_posix() for crate in seen}
    return closure


def flatten(globs):
    if isinstance(globs, str):
        return [globs]
    return [glob for item in globs for glob in flatten(item)]


def verify_groups(args):
    """Verify every tested crate has a path filter covering it and its dependencies."""
    expected = tested_crates(args.groups_file)
    steps = load_yaml(WORKFLOW_FILE)["jobs"]["changes"]["steps"]
    filters = yaml.safe_load(
        next(step["with"]["filters"] for step in steps if step.get("id") == "crates")
    )
    actual = sorted(filters)

    if actual != expected:
        github_error(
            f"Crate filters {actual} in {WORKFLOW_FILE} do not match tested crates {expected}. "
            f"Add a filter for each crate, or exclude it in {args.groups_file}."
        )
        return 1

    dirs = crate_dirs()
    failed = False
    for crate in expected:
        globs = flatten(filters[crate])
        missing = sorted(d for d in dirs[crate] if f"{d}/**/!(*.md)" not in globs)
        if missing:
            github_error(f"The {crate} filter in {WORKFLOW_FILE} misses {missing}.")
            failed = True
    if failed:
        return 1

    print(f"Every tested crate has a path filter covering it and its dependencies: {expected}")
    return 0


def dashd_env():
    path = ROOT / "contrib" / "setup-dashd.py"
    spec = importlib.util.spec_from_file_location("setup_dashd", path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module.setup()


def run_tests(args):
    """Run tests for the given crates, or for every tested crate."""
    selected = args.crates or tested_crates(args.groups_file)

    env = os.environ.copy()
    if DASHD_CRATES.intersection(selected):
        env.update(dashd_env())
        if not env.get("DASHD_TEST_RETAIN_DIR"):
            env["DASHD_TEST_RETAIN_DIR"] = str(DASHD_TEST_RETAIN_DIR)

    coverage = args.coverage
    if coverage:
        github_output("crate_flags", ",".join(selected))

    failed = []
    for name, cmd in test_commands(selected, coverage):
        print(f"::group::{name}", flush=True)
        try:
            if subprocess.run(cmd, env=env).returncode != 0:
                failed.append(name)
                github_error(
                    f"{name} failed on {args.os}. The end of the group shows the compile error "
                    "or cargo's list of failing test targets."
                )
        finally:
            print("::endgroup::", flush=True)

    if failed:
        print("\n" + "=" * 40)
        print(f"FAILED TESTS on {args.os}:")
        for f in failed:
            print(f"  - {f}")
        print("=" * 40)
        return 1

    return 0


def test_commands(crates, coverage):
    """Return the named cargo commands that test the crates.

    One cargo run builds a shared crate once. Separate runs enable different
    features in it, so each run would compile it again.
    """
    # Without any `-p`, cargo would test the whole workspace
    if not crates:
        return []
    packages = [arg for crate in crates for arg in ("-p", crate)]
    tool = ["llvm-cov", "--no-report"] if coverage else ["test"]
    commands = [
        (f"Testing {', '.join(crates)}", ["cargo", *tool, *packages, "--all-features", "--no-fail-fast"])
    ]
    # `--all-features` enables `keep-finalized-transactions`, so only this run tests the default path
    if not coverage and "key-wallet-manager" in crates:
        commands.append(
            ("Testing key-wallet-manager with default features",
             ["cargo", "test", "-p", "key-wallet-manager", "--no-fail-fast"])
        )
    return commands


def check_crates(args):
    """Check that each tested crate compiles on its own with all features and targets.

    The tests build the crates together, so a crate can lean on a feature
    that another tested crate enables in a shared dependency.
    The test targets add the features of the crate's own dev-dependencies, so
    the library and bins are also checked without them. Doc tests are not covered.
    """
    failed = []
    for crate in tested_crates(args.groups_file):
        print(f"::group::Checking {crate}", flush=True)
        try:
            # A list, not a generator, so a failed first check doesn't skip the second
            if any([subprocess.run(cmd).returncode for cmd in check_commands(crate)]):
                failed.append(crate)
                github_error(f"{crate} does not compile on its own. Is a feature of a dependency missing?")
        finally:
            print("::endgroup::", flush=True)

    return 1 if failed else 0


def check_commands(crate):
    """Return the cargo commands that check the crate on its own."""
    cmd = ["cargo", "check", "-p", crate, "--all-features"]
    return [cmd, [*cmd, "--all-targets"]]


def main():
    parser = argparse.ArgumentParser(description="CI configuration management")
    parser.add_argument(
        "--groups-file",
        type=Path,
        default=Path(".github/ci-groups.yml"),
        help="Path to ci-groups.yml",
    )

    subparsers = parser.add_subparsers(dest="command", required=True)

    subparsers.add_parser("verify-groups", help="Verify every tested crate has a path filter")

    test_parser = subparsers.add_parser("test", help="Run tests for some crates, or for all")
    test_parser.add_argument("crates", nargs="*", help="Crate names (default: all)")
    test_parser.add_argument(
        "--os", default=os.environ.get("CI_OS", "local"), help="OS name for error messages"
    )
    test_parser.add_argument(
        "--coverage",
        action="store_true",
        help="Use cargo-llvm-cov for coverage collection",
    )

    subparsers.add_parser("check-crates", help="Check each tested crate compiles on its own")

    args = parser.parse_args()

    commands = {
        "verify-groups": verify_groups,
        "test": run_tests,
        "check-crates": check_crates,
    }

    return commands[args.command](args)


if __name__ == "__main__":
    sys.exit(main())
