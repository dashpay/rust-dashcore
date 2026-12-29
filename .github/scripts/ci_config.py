#!/usr/bin/env python3
"""CI configuration management script.

Used by GitHub Actions workflows for test management.

Subcommands:
    verify-groups    Check all workspace crates are assigned to test groups
    run-group        Run tests for all crates in some groups, or in every group
    empty-groups     Print matrix `exclude` entries for groups without crates
"""

import argparse
import importlib.util
import json
import os
import re
import subprocess
import sys
import tomllib
from pathlib import Path

import yaml

# Groups whose tests run against a regtest dashd (ffi: dash-spv-ffi's dashd_sync;
# node-runtime: dash-testkit's MixedNetwork starts dashd from DASHD_PATH;
# node-conformance: dashd-node's *_dashd tests)
DASHD_GROUPS = {"spv", "ffi", "node-runtime", "node-conformance"}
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

    if verify_layer_groups(workspace_crates, groups) != 0:
        return 1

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

    actual = sorted(
        name.strip().strip('"').strip("'") for name in match.group(1).split(",")
    )

    if actual != expected:
        github_error(
            f"Hardcoded matrix {actual} does not match ci-groups.yml {expected}. "
            f"Update the group list in {workflow_file}."
        )
        return 1

    print(f"Hardcoded matrix matches ci-groups.yml: {expected}")
    return 0


# The node test groups that hold exactly the workspace crates of some layers
# (contrib/node/layers.toml, SB0 §2.1): check-pure.sh and check-shared.sh
# check those layers, and the groups run their tests.
LAYER_GROUPS = {"node-pure": {"P", "Pn"}, "node-shared": {"S"}}


def verify_layer_groups(workspace_crates, groups):
    """Verify the layer-bound groups hold exactly their layers' crates."""
    layers_file = Path("contrib/node/layers.toml")
    if not layers_file.exists():
        return 0
    with open(layers_file, "rb") as f:
        listed = tomllib.load(f)["crates"]
    layer = {
        name: spec if isinstance(spec, str) else spec["layer"]
        for name, spec in listed.items()
    }
    errors = []
    for group, layers in LAYER_GROUPS.items():
        members = set(groups.get(group) or [])
        for crate in sorted(workspace_crates):
            if layer.get(crate) in layers and crate not in members:
                errors.append(
                    f"{crate} is a {layer[crate]} crate but not in the {group} group"
                )
        for crate in sorted(members & workspace_crates):
            if layer.get(crate) not in layers:
                errors.append(
                    f"{crate} is in the {group} group but layers.toml puts it in "
                    f"{layer.get(crate, 'no layer')}, not {' or '.join(sorted(layers))}"
                )
    for error in errors:
        github_error(error)
    if not errors:
        print(f"Layer-bound groups match contrib/node/layers.toml: {', '.join(LAYER_GROUPS)}")
    return 1 if errors else 0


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
    for group in selected:
        for crate in groups[group] or []:
            github_group_start(f"Testing {crate}")

            try:
                if coverage:
                    cmd = ["cargo", "llvm-cov", "--no-report", "-p", crate, "--all-features"]
                else:
                    cmd = ["cargo", "test", "-p", crate, "--all-features"]
                result = subprocess.run(cmd, env=env)

                if (
                    result.returncode == 0
                    and not coverage
                    and crate == "key-wallet-manager"
                ):
                    result = subprocess.run(["cargo", "test", "-p", crate], env=env)

                if result.returncode != 0:
                    failed.append(crate)
                    github_error(f"Test failed for {crate} on {args.os}")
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


def empty_groups(args):
    """Print, as JSON, matrix `exclude` entries for the groups without crates."""
    groups = load_yaml(args.groups_file).get("groups", {})
    print(json.dumps([{"group": name} for name, crates in groups.items() if not crates]))
    return 0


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

    subparsers.add_parser("empty-groups", help="Print matrix excludes for empty groups")

    args = parser.parse_args()

    commands = {
        "verify-groups": verify_groups,
        "run-group": run_group_tests,
        "empty-groups": empty_groups,
    }

    return commands[args.command](args)


if __name__ == "__main__":
    sys.exit(main())
