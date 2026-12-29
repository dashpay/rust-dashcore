# GitHub Actions recipes, run as `just gha::<recipe>`

import "../mod.just"

# `gh actions-lock` looks for `.github/workflows` under the current directory.
set working-directory := ".."

# Pin every action in `actions.lock` at a full version tag, which Dependabot then bumps.
# Use `taiki-e/install-action@v2` with `tool:`, not tags like `@just`. Those are recreated
# outside the branch history on every release, so their pins stop resolving.
lock:
    gh actions-lock --no-interactive

# Install or upgrade the `gh actions-lock` extension
setup:
    gh extension install github/gh-actions-lock --force

# Check that `actions.lock` covers every action and each pin resolves
verify:
    gh actions-lock --verify

# List the crates CI tests
tested-crates:
    @cargo metadata --no-deps --format-version 1 | {{ python }} -c 'import json, sys; print(*(p["name"] for p in json.load(sys.stdin)["packages"] if p["name"] not in sys.argv[1:]))' {{ untested_crates }}

# List the tested crates that files changed since `base` affect, with their dependents
affected-crates base:
    @{{ python }} .github/scripts/affected_crates.py crates {{ base }} {{ untested_crates }}

# List the files changed since `base` that can behave differently on another OS or architecture
platform-files base:
    @{{ python }} .github/scripts/affected_crates.py platforms {{ base }}

# A test run builds its crates together, which can hide a missing feature. The test targets add
# the features of a crate's dev-dependencies, so the library and bins are also checked without them.
# Check that each tested crate compiles on its own
[script("bash")]
check-crates:
    set -euo pipefail
    crates=$({{ just_executable() }} gha::tested-crates)
    failed=0
    for crate in $crates; do
        echo "::group::Checking $crate"
        ok=1
        cargo check -p "$crate" --all-features || ok=0
        cargo check -p "$crate" --all-features --all-targets || ok=0
        echo "::endgroup::"
        if [[ $ok == 0 ]]; then
            echo "::error::$crate does not compile on its own. Is a feature of a dependency missing?"
            failed=1
        fi
    done
    exit $failed

# Test the workflow scripts
test-scripts:
    {{ python }} -m unittest discover -s .github/scripts -p 'test_*.py'
