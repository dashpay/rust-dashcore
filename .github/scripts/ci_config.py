#!/usr/bin/env python3
"""CI configuration management script.

Used by GitHub Actions workflows for test management.

Subcommands:
    verify-groups    Check all workspace crates are assigned to test groups
    run-group        Run tests for all crates in some groups, or in every group
    check-crates     Check that each tested crate compiles on its own
"""

import argparse
import importlib.util
import json
import os
import re
import subprocess
import sys
from pathlib import Path

import yaml

# Groups whose tests run against a regtest dashd
DASHD_GROUPS = {"rpc", "spv"}
ROOT = Path(__file__).resolve().parents[2]
# Absolute, as cargo runs each crate's tests from that crate's directory
DASHD_TEST_RETAIN_DIR = ROOT / "target" / "dashd-test-logs"


def get_workspace_metadata():
    """Get workspace metadata from cargo."""
    result = subprocess.run(
        ["cargo", "metadata", "--no-deps", "--format-version", "1"],
        capture_output=True,
        text=True,
        check=True,
    )
    return json.loads(result.stdout)


def load_yaml(path: Path):
    """Load YAML file with error handling."""
    try:
        with open(path) as f:
            content = yaml.safe_load(f)
            return content if content is not None else {}
    except FileNotFoundError:
        github_error(f"Configuration file not found: {path}")
        sys.exit(1)
    except yaml.YAMLError as e:
        github_error(f"Invalid YAML in {path}: {e}")
        sys.exit(1)


def github_error(msg: str):
    """Print GitHub Actions error annotation."""
    print(f"::error::{msg}")


def github_notice(msg: str):
    """Print GitHub Actions notice annotation."""
    print(f"::notice::{msg}")


def github_group_start(name: str):
    """Start a GitHub Actions log group."""
    print(f"::group::{name}", flush=True)


def github_group_end():
    """End a GitHub Actions log group."""
    print("::endgroup::", flush=True)


def github_output(name: str, value: str):
    """Write a GitHub Actions output variable."""
    output_file = os.environ.get("GITHUB_OUTPUT")
    if output_file:
        with open(output_file, "a") as f:
            f.write(f"{name}={value}\n")


def verify_groups(args):
    """Verify all workspace crates are assigned to test groups."""
    metadata = get_workspace_metadata()
    workspace_crates = {pkg["name"] for pkg in metadata["packages"]}

    config = load_yaml(args.groups_file)
    groups = config.get("groups", {})

    assigned = set()
    for group_crates in groups.values():
        if group_crates:
            assigned.update(group_crates)
    assigned.update(config.get("excluded", []) or [])

    unassigned = workspace_crates - assigned
    if unassigned:
        github_error(
            f"Crates not assigned to any test group: {', '.join(sorted(unassigned))}"
        )
        print("\nPlease add them to a group or 'excluded' section in ci-groups.yml")
        return 1

    print(f"All {len(workspace_crates)} workspace crates are assigned to test groups")

    # Verify the hardcoded matrix in build-and-test.yml matches ci-groups.yml
    workflow_file = Path(".github/workflows/build-and-test.yml")
    expected = sorted(groups.keys())

    try:
        with open(workflow_file) as f:
            content = f.read()
    except FileNotFoundError:
        github_error(f"Workflow file not found: {workflow_file}")
        return 1

    match = re.search(r'group:\s*\[([^\]]+)\]', content)
    if not match:
        github_error(f"No hardcoded group matrix found in {workflow_file}")
        return 1

    entries = [entry.strip().strip('"').strip("'") for entry in match.group(1).split(",")]
    if not all(entry.strip() for entry in entries):
        github_error(f"Empty group entry in the hardcoded matrix of {workflow_file}")
        return 1

    actual = sorted(group for entry in entries for group in entry.split())

    if actual != expected:
        github_error(
            f"Hardcoded matrix {actual} does not match ci-groups.yml {expected}. "
            f"Update the group list in {workflow_file}."
        )
        return 1

    print(f"Hardcoded matrix matches ci-groups.yml: {expected}")
    return 0


def dashd_env():
    """Return dashd's env vars, fetching it and the test data if missing."""
    path = ROOT / "contrib" / "setup-dashd.py"
    spec = importlib.util.spec_from_file_location("setup_dashd", path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module.setup()


def run_group_tests(args):
    """Run tests for all crates in the given groups, or in every group."""
    config = load_yaml(args.groups_file)
    groups = config.get("groups", {})

    selected = args.groups or list(groups)
    unknown = [group for group in selected if group not in groups]
    if unknown:
        github_error(f"Unknown group: {', '.join(unknown)}")
        return 1

    env = os.environ.copy()
    if DASHD_GROUPS.intersection(selected):
        env.update(dashd_env())
        if not env.get("DASHD_TEST_RETAIN_DIR"):
            env["DASHD_TEST_RETAIN_DIR"] = str(DASHD_TEST_RETAIN_DIR)

    coverage = args.coverage
    if coverage:
        github_output("crate_flags", ",".join(selected))

    failed = []
    for name, cmd in test_commands(group_crates(groups, selected), coverage):
        github_group_start(name)
        try:
            if subprocess.run(cmd, env=env).returncode != 0:
                failed.append(name)
                github_error(
                    f"{name} failed on {args.os}. The end of the group shows the compile error "
                    "or cargo's list of failing test targets."
                )
        finally:
            github_group_end()

    if failed:
        print("\n" + "=" * 40)
        print(f"FAILED TESTS ({', '.join(selected)} on {args.os}):")
        for f in failed:
            print(f"  - {f}")
        print("=" * 40)
        return 1

    return 0


def group_crates(groups, selected):
    """Return the crates of the selected groups, in group order."""
    return [crate for group in selected for crate in groups[group] or []]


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

    The tests build the crates of a group together, so a crate can lean on a
    feature that another crate of its group enables in a shared dependency.
    The test targets add the features of the crate's own dev-dependencies, so
    the library and bins are also checked without them. Doc tests are not covered.
    """
    config = load_yaml(args.groups_file)
    groups = config.get("groups", {})

    failed = []
    for crate in group_crates(groups, list(groups)):
        github_group_start(f"Checking {crate}")
        try:
            # A list, not a generator, so a failed first check doesn't skip the second
            if any([subprocess.run(cmd).returncode for cmd in check_commands(crate)]):
                failed.append(crate)
                github_error(f"{crate} does not compile on its own. Is a feature of a dependency missing?")
        finally:
            github_group_end()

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

    subparsers.add_parser("verify-groups", help="Verify all crates assigned to groups")

    run_group_parser = subparsers.add_parser(
        "run-group", help="Run tests for some groups, or for every group"
    )
    run_group_parser.add_argument("groups", nargs="*", help="Group names (default: all)")
    run_group_parser.add_argument(
        "--os", default=os.environ.get("CI_OS", "local"), help="OS name for error messages"
    )
    run_group_parser.add_argument(
        "--coverage",
        action="store_true",
        help="Use cargo-llvm-cov for coverage collection",
    )

    subparsers.add_parser("check-crates", help="Check each tested crate compiles on its own")

    args = parser.parse_args()

    commands = {
        "verify-groups": verify_groups,
        "run-group": run_group_tests,
        "check-crates": check_crates,
    }

    return commands[args.command](args)


if __name__ == "__main__":
    sys.exit(main())
