# Workspace-wide recipes; crate recipes run as `just <crate>::<recipe>`

import "mod.just"

mod gha ".github/mod.just"
mod dash-fuzz "fuzz/mod.just"
mod dash-spv
mod dash-spv-bench
mod masternode-seeds-fetcher

setup_dashd := quote(root / "contrib" / "setup-dashd.py")

export DASHD_TEST_RETAIN_DIR := env("DASHD_TEST_RETAIN_DIR", root / "target" / "dashd-test-logs")

# dash-spv takes about as long as every other crate together, so CI tests it in a job of its own
spv_crates := "dash-spv dash-network-seeds"
spv_packages := prepend("-p ", spv_crates)
all_packages := "--workspace " + prepend("--exclude ", untested_crates)
others_packages := all_packages + " " + prepend("--exclude ", spv_crates)

rust_version := replace_regex(read(root / "Cargo.toml"), '(?s).*\nrust-version = "(\d+\.\d+)[^"]*".*', '$1')

# List every recipe
default:
    @{{ just_executable() }} --list --list-submodules

# Format the workspace
fmt:
    cargo fmt --all

# Run clippy with every lint profile
lint:
    {{ python }} contrib/run_clippy.py

# Run the pre-commit hooks, push stage included
check:
    pre-commit run --all-files --hook-stage push

# Build the docs with warnings denied
[env("RUSTDOCFLAGS", "-D warnings")]
doc:
    cargo doc --workspace --all-features --no-deps

# `rust-toolchain.toml` overrides rustup's default, so name the toolchain
[private]
msrv-toolchain:
    rustup toolchain install {{ rust_version }} --profile minimal

# Resolve `Cargo.lock` on the MSRV, as a clean checkout there would
msrv-lock: msrv-toolchain
    cargo +{{ rust_version }} generate-lockfile

# Check that the workspace compiles on the MSRV
msrv: msrv-toolchain
    cargo +{{ rust_version }} check --workspace --all-features

# Audit dependencies with cargo-deny
deny:
    cargo deny check

# `--all-features` turns on `keep-finalized-transactions`, so key-wallet-manager also runs with its defaults
# Run the tests of `spv` (dash-spv and its seeds), `others` (every other tested crate) or `all`
test group="all": (_cargo "test" group)
    {{ if group == "spv" { "" } else { "cargo test -p key-wallet-manager --no-fail-fast" } }}

# CI skips the summary, as its next step writes the lcov report
# Run the tests of a group under cargo-llvm-cov and print a coverage summary
coverage group="all": _coverage-clean (_cargo "llvm-cov --no-report" group)
    {{ if env("GITHUB_ACTIONS", "") == "true" { "" } else { "cargo llvm-cov report --summary-only" } }}

_coverage-clean:
    cargo llvm-cov clean --workspace

_cargo command group:
    {{ python }} {{ setup_dashd }} -- cargo {{ command }} {{ if group == "spv" { spv_packages } else if group == "others" { others_packages } else if group == "all" { all_packages } else { error("unknown test group: " + group) } }} --all-features --no-fail-fast

# Defaults to the core crypto crates for their unsafe code
# Run crates' tests under AddressSanitizer on nightly
[script("bash")]
[unix]
asan *crates="dashcore dashcore_hashes":
    set -euo pipefail
    export RUST_BACKTRACE=1 SKIP_DASHD_TESTS=1
    export RUSTFLAGS="-Zsanitizer=address -Cdebuginfo=2 -Cforce-frame-pointers=yes"
    export ASAN_OPTIONS="symbolize=1:allow_addr2line=1" LSAN_OPTIONS="fast_unwind_on_malloc=0"
    host=$(rustc +nightly -vV | sed -n 's/^host: //p')
    for crate in {{ crates }}; do
        cargo +nightly test -Zbuild-std --target "$host" -p "$crate" --lib --tests
    done

# Run crates' tests under AddressSanitizer on nightly
[windows]
asan *crates:
    {{ error(unix_only) }}

# Defaults to dash-spv for its concurrent async code
# Run crates' tests under ThreadSanitizer on nightly
[script("bash")]
[unix]
tsan *crates="dash-spv":
    set -euo pipefail
    export RUST_BACKTRACE=1 SKIP_DASHD_TESTS=1
    export RUSTFLAGS="-Zsanitizer=thread -Cdebuginfo=2" TSAN_OPTIONS="second_deadlock_stack=1"
    host=$(rustc +nightly -vV | sed -n 's/^host: //p')
    for crate in {{ crates }}; do
        cargo +nightly test -Zbuild-std --target "$host" -p "$crate" --lib --tests
    done

# Run crates' tests under ThreadSanitizer on nightly
[windows]
tsan *crates:
    {{ error(unix_only) }}
