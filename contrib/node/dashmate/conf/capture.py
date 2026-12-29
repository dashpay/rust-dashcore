#!/usr/bin/env python3
"""Render the dash.conf dashmate writes for its Core service (presets testnet-evonode and local)
with dashmate's own renderer, and write the dashd-node fixtures; --check re-renders and compares
byte for byte.

The values dashmate generates per node or the operator enters become markers, which the test
fills in: each rpcauth value, the operator key and the Tor control value."""

import argparse
import pathlib
import re
import subprocess
import sys

REPO = pathlib.Path(__file__).resolve().parents[4]
HERE = pathlib.Path(__file__).resolve().parent
FIXTURES = REPO / "dashd-node/tests/fixtures/dashmate"
PRESETS = ("testnet-evonode", "local")
PLATFORM_COMMIT = "e6fba41a5450a57bb4e6b502d3613158d99cb1bf"

# Each marker with the number of lines it replaces in every preset's render.
MARKERS = (
    (re.compile(r"^(rpcauth=[^:\n]+:).*$", re.M), r"\1@RPCAUTH@", 6),
    (re.compile(r"^(masternodeblsprivkey=).*$", re.M), r"\1@OPERATOR_KEY@", 1),
    (re.compile(r"^(torpassword=).*$", re.M), r"\1@TOR_CONTROL@", 1),
)


def platform_head(root):
    out = subprocess.run(
        ["git", "-C", str(root), "rev-parse", "HEAD"], check=True, capture_output=True, text=True
    )
    return out.stdout.strip()


def render(root, preset):
    out = subprocess.run(
        [
            "node",
            "--require",
            str(root / ".pnp.cjs"),
            "--loader",
            str(root / ".pnp.loader.mjs"),
            str(HERE / "render.mjs"),
            str(root),
            preset,
        ],
        check=True,
        capture_output=True,
        text=True,
    )
    text = out.stdout
    for pattern, marker, expected in MARKERS:
        text, count = pattern.subn(marker, text)
        if count != expected:
            sys.exit(f"{preset}: {marker} replaced {count} lines, expected {expected}")
    return text


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--platform", required=True, type=pathlib.Path,
                    help="a dashpay/platform checkout at the pinned commit")
    ap.add_argument("--check", action="store_true",
                    help="compare with the committed fixtures instead of writing them")
    args = ap.parse_args()
    root = args.platform.resolve()

    head = platform_head(root)
    if head != PLATFORM_COMMIT:
        sys.exit(f"platform checkout is at {head}, expected {PLATFORM_COMMIT}")

    failed = False
    for preset in PRESETS:
        text = render(root, preset)
        path = FIXTURES / f"{preset}.conf"
        if args.check:
            if path.read_text() != text:
                print(f"{path.relative_to(REPO)}: differs from the render", file=sys.stderr)
                failed = True
            else:
                print(f"{path.relative_to(REPO)}: matches")
        else:
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(text)
            print(f"{path.relative_to(REPO)}: written")
    sys.exit(1 if failed else 0)


if __name__ == "__main__":
    main()
