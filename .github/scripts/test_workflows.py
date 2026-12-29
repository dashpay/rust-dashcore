import re
import unittest
from pathlib import Path

WORKFLOWS = Path(__file__).resolve().parents[1] / "workflows"
CACHE = "Swatinem/rust-cache@"
RESOLVE = ("cargo generate-lockfile", "just msrv-lock")
# The MSRV job must resolve with the MSRV toolchain to prove a fresh checkout builds there.
RESOLVE_BY_JOB = {"msrv": ("just msrv-lock",)}


def jobs(text):
    """Returns the lines of each job in a workflow, without blank and comment lines."""
    found, name, in_jobs = {}, None, False
    for line in text.splitlines():
        if not line.strip() or line.lstrip().startswith("#"):
            continue
        if not line.startswith(" "):
            in_jobs, name = line.rstrip() == "jobs:", None
        elif in_jobs and (match := re.fullmatch(r"  ([\w-]+):\s*", line)):
            name = match[1]
            found[name] = []
        elif name:
            found[name].append(line)
    return found


def unresolved_caches(text):
    """Returns the jobs that restore a rust-cache before a step resolves `Cargo.lock`.

    `Cargo.lock` is gitignored, so without one the cache key never changes and the cache never refreshes.
    """
    unresolved = []
    for name, lines in jobs(text).items():
        commands = RESOLVE_BY_JOB.get(name, RESOLVE)
        for line in lines:
            if any(command in line for command in commands):
                break
            if CACHE in line:
                unresolved.append(name)
                break
    return unresolved


def workflow(*steps, job="test"):
    return "on: push\njobs:\n  " + job + ":\n    steps:\n" + "".join(f"      - {step}\n" for step in steps)


CHECKOUT = "uses: actions/checkout@v7.0.1"
GENERATE = "run: cargo generate-lockfile"
RUST_CACHE = "uses: Swatinem/rust-cache@v2.9.3"


class RustCacheTests(unittest.TestCase):
    def test_every_rust_cache_resolves_the_lockfile_first(self):
        cached = 0
        for path in sorted(WORKFLOWS.glob("*.yml")):
            text = path.read_text()
            in_jobs = sum("".join(lines).count(CACHE) for lines in jobs(text).values())
            self.assertEqual(in_jobs, text.count(CACHE), f"{path.name}: a rust-cache step outside a parsed job")
            self.assertEqual(unresolved_caches(text), [], path.name)
            cached += in_jobs
        self.assertGreater(cached, 0)

    def test_a_missing_or_late_resolve_step_is_caught(self):
        self.assertEqual(unresolved_caches(workflow(CHECKOUT, GENERATE, RUST_CACHE)), [])
        self.assertEqual(unresolved_caches(workflow(CHECKOUT, RUST_CACHE)), ["test"])
        self.assertEqual(unresolved_caches(workflow(CHECKOUT, RUST_CACHE, GENERATE)), ["test"])
        self.assertEqual(unresolved_caches(workflow(CHECKOUT, GENERATE, RUST_CACHE).replace("- run", "# - run")), ["test"])

    def test_msrv_resolves_with_its_own_recipe(self):
        self.assertEqual(unresolved_caches(workflow("run: just msrv-lock", RUST_CACHE, job="msrv")), [])
        self.assertEqual(unresolved_caches(workflow(GENERATE, RUST_CACHE, job="msrv")), ["msrv"])

    def test_each_job_needs_its_own_resolve_step(self):
        text = workflow(GENERATE, RUST_CACHE, job="first") + "  second:\n    steps:\n      - " + RUST_CACHE + "\n"
        self.assertEqual(unresolved_caches(text), ["second"])


if __name__ == "__main__":
    unittest.main()
