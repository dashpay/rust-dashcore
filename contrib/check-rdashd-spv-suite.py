#!/usr/bin/env python3
"""Verify that a `SPV_IMPL=rdashd cargo test -p dash-spv --test dashd_sync -- --show-output`
run actually exercised every suite test against rdashd or logged it as out."""

import os
import re
import sys
from pathlib import Path

TEST_ANY_OK = re.compile(r"^test (\S+) \.\.\. ok$")
TEST_SLOW = re.compile(r"^test \S+ has been running for over \d+ seconds$")
TEST_RESULT = re.compile(
    r"^test result: ok\. (\d+) passed; (\d+) failed; (\d+) ignored; \d+ measured; (\d+) filtered out"
)
IN_LINE = re.compile(r"^\[rdashd-in\] (\S+)$")
OUT_LINE = re.compile(r"^\[rdashd-out\] (\S+): ")
RATCHET_LINE = re.compile(r"^rdashd -spv suite: (\d+) out$")


def base_name(full: str) -> str:
    parts = full.split("::")
    return "::".join(parts[:2]) if len(parts) >= 2 else full


def main() -> int:
    if len(sys.argv) != 2:
        print(f"usage: {sys.argv[0]} <cargo-test-output>", file=sys.stderr)
        return 2

    if "SKIP_DASHD_TESTS" in os.environ:
        print("FAIL: SKIP_DASHD_TESTS is set", file=sys.stderr)
        return 1

    lines = Path(sys.argv[1]).read_text(encoding="utf-8", errors="replace").splitlines()
    all_ok_count = 0
    suite_cases: set[str] = set()
    in_cases: set[str] = set()
    out_cases: set[str] = set()
    ratchet_out: int | None = None
    result_counts: tuple[int, int, int, int] | None = None
    errors: list[str] = []

    for line in lines:
        if m := TEST_RESULT.match(line):
            result_counts = tuple(int(m.group(i)) for i in (1, 2, 3, 4))
        elif line.startswith("test result:"):
            errors.append(f"unexpected test result line: {line!r}")
        elif TEST_SLOW.match(line):
            continue
        elif line.startswith("test "):
            m = TEST_ANY_OK.match(line)
            if not m:
                errors.append(f"unparseable test line: {line!r}")
            else:
                all_ok_count += 1
                if m.group(1).startswith("tests_"):
                    suite_cases.add(m.group(1))
        elif m := IN_LINE.match(line):
            in_cases.add(m.group(1))
        elif m := OUT_LINE.match(line):
            out_cases.add(m.group(1))
        elif m := RATCHET_LINE.match(line):
            ratchet_out = int(m.group(1))

    if result_counts is None:
        errors.append("missing `test result: ok.` line")
    else:
        passed, failed, ignored, filtered = result_counts
        if failed != 0 or ignored != 0 or filtered != 0:
            errors.append(
                f"expected 0 failed/ignored/filtered, got failed={failed} ignored={ignored} filtered={filtered}"
            )
        if passed != all_ok_count:
            errors.append(f"test result passed ({passed}) != parsed `test ... ok` lines ({all_ok_count})")

    if ratchet_out is None:
        errors.append("missing `rdashd -spv suite: N out` line from ratchet test")
    if not suite_cases:
        errors.append("no `test tests_* ... ok` lines found")
    if not in_cases:
        errors.append("no `[rdashd-in]` lines found (was SPV_IMPL=rdashd set?)")

    both = sorted(in_cases & out_cases)
    if both:
        errors.append(f"tests reported as both in and out: {both}")

    uncovered = sorted(suite_cases - in_cases - out_cases)
    if uncovered:
        errors.append(
            f"{len(uncovered)} suite test(s) neither spawned rdashd nor logged [rdashd-out]: {uncovered}"
        )

    distinct_in = {base_name(t) for t in in_cases}
    distinct_out = {base_name(t) for t in out_cases}
    if ratchet_out is not None and len(distinct_out) != ratchet_out:
        errors.append(
            f"distinct [rdashd-out] tests ({len(distinct_out)}) != ratchet ({ratchet_out})"
        )

    if errors:
        for err in errors:
            print(f"FAIL: {err}", file=sys.stderr)
        return 1

    print(
        f"rdashd -spv suite verified: {len(distinct_in)} in, {len(distinct_out)} out "
        f"({len(out_cases)} out cases, {len(suite_cases)} suite cases, {all_ok_count} total passed)"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
