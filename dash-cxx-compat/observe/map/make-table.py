#!/usr/bin/env python3
"""Writes src/counts.rs from the `walk` lines of counts.txt."""
from pathlib import Path

here = Path(__file__).resolve().parent
walk = [int(line.split()[2]) for line in (here / "counts.txt").read_text().splitlines() if line.startswith("walk")]
counts = sorted(set(walk))
assert walk[:-1] == counts, "the walk ends with its last count a second time"
rows, row = [], "   "
for text in (f" {c}," for c in counts):
    if len(row + text) > 100:
        rows.append(row)
        row = "   "
    row += text
rows.append(row)
(here.parents[1] / "src" / "counts.rs").write_text(
    "// Made by observe/map/make-table.py from observe/map/counts.txt.\n"
    f"#[rustfmt::skip]\npub(crate) const COUNTS: [u64; {len(counts)}] = [\n" + "\n".join(rows) + "\n];\n"
)
