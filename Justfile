# Workspace-wide recipes; crate recipes run as `just <crate>::<recipe>`

import "mod.just"

mod gha ".github/mod.just"
mod dash-fuzz "fuzz/mod.just"
mod dash-spv
mod dash-spv-bench
mod masternode-seeds-fetcher

setup_dashd := quote(root / "contrib" / "setup-dashd.py")

export DASHD_TEST_RETAIN_DIR := env("DASHD_TEST_RETAIN_DIR", root / "target" / "dashd-test-logs")

all_packages := "--workspace " + prepend("--exclude ", untested_crates)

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
    cargo deny --all-features check

# Run the tests of the given crates, or of every tested crate
test *crates: (_cargo "test" crates)

# CI skips the summary, as its next step writes the lcov report
# Run the tests of the given crates, or of every tested crate, under cargo-llvm-cov and print a coverage summary
coverage *crates: _coverage-clean (_cargo "llvm-cov --no-report" crates)
    {{ if env("GITHUB_ACTIONS", "") == "true" { "" } else { "cargo llvm-cov report --summary-only" } }}

_coverage-clean:
    cargo llvm-cov clean --workspace

# `--all-features` turns on `keep-finalized-transactions`, so key-wallet-manager also runs with its defaults.
# Wallet backups depend on `bls` and `eddsa`, so their tests also run with only one of them
_cargo command crates:
    {{ python }} {{ setup_dashd }} -- cargo {{ command }} {{ if crates == "" { all_packages } else { prepend("-p ", crates) } }} --all-features --no-fail-fast
    {{ if crates =~ '^$|(^| )key-wallet-manager( |$)' { "cargo " + command + " -p key-wallet-manager --no-fail-fast" } else { "" } }}
    {{ if crates =~ '^$|(^| )key-wallet-manager( |$)' { "cargo " + command + " -p key-wallet-manager --features bls --test wallet_backup_layouts" } else { "" } }}
    {{ if crates =~ '^$|(^| )key-wallet-manager( |$)' { "cargo " + command + " -p key-wallet-manager --features eddsa --test wallet_backup_layouts" } else { "" } }}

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

# Dash Platform builds these crates for wasm32
wasm32_crates := "dashcore dashcore-crypto dashcore_hashes dashcore-private dash-network dash-network-seeds dashcore-rpc-json key-wallet"

# Debian's clang adds the host's libc headers to wasm32 builds of the C dependencies
# The tests read fixtures by their absolute path, so wasmtime shares the repository at that path
# TODO: drop the `dash-pkc` debug assertions override once we move to `dash-pkc` 0.5.0-beta, which
# reads the blst constants unaligned. Until then the assertions abort on its misaligned reads on wasm32.
# Run the tests of the given crates, or of every crate Dash Platform builds for wasm32, under wasmtime
[unix]
test-wasm32 *crates=wasm32_crates:
    rustup target add wasm32-wasip1
    CFLAGS_wasm32_wasip1="${CFLAGS_wasm32_wasip1:-} -nostdlibinc" CARGO_TARGET_WASM32_WASIP1_RUNNER="wasmtime run --dir {{ justfile_directory() }}::{{ justfile_directory() }}" cargo test --config 'profile.dev.package.dash-pkc.debug-assertions=false' --target wasm32-wasip1 {{ prepend("-p ", crates) }} --all-features --lib --tests

# Run the tests of the given crates, or of every crate Dash Platform builds for wasm32, under wasmtime
[windows]
test-wasm32 *crates:
    {{ error(unix_only) }}
