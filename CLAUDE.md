# CLAUDE.md

This file provides guidance to Claude Code (claude.ai/code) when working with code in this repository.

## Project Overview

rust-dashcore is a Rust implementation of the Dash cryptocurrency protocol library. It provides:
- Block and transaction serialization/deserialization
- Script evaluation and address generation
- Network protocol implementation
- SPV (Simplified Payment Verification) client
- HD wallet functionality (BIP32/BIP39/DIP9)
- FFI bindings for C and Swift integration
- JSON-RPC client for Dash Core nodes

**IMPORTANT**: This library should NOT be used for consensus code. The exact behavior of the consensus-critical parts of Dash Core cannot be replicated without an exact copy of the C++ code.

## Repository Structure

### Core Libraries
- `dash/` - Core Dash protocol implementation (blocks, transactions, scripts, addresses)
- `hashes/` - Cryptographic hash implementations (SHA256, X11, Blake3)
- `internals/` - Internal utilities and macros

### SPV
- `dash-spv/` - SPV client implementation
- `dash-spv-ffi/` - C-compatible FFI bindings for SPV client
- `dash-spv-cli/` - Command-line binaries (`dash-spv`, and `dash-spv-ffi` for exercising the C API); the only place `clap` lives

### Wallet & Keys
- `key-wallet/` - Comprehensive HD wallet implementation with multi-account support, address pools, and transaction management (see key-wallet/CLAUDE.md for detailed architecture)
- `key-wallet-ffi/` - C-compatible FFI bindings for wallet functionality

### RPC & Integration
- `rpc-client/` - JSON-RPC client for Dash Core nodes
- `rpc-json/` - JSON types for RPC communication

### Testing
- `fuzz/` - Fuzzing tests for security testing

## Build Commands

### Basic Rust Build
```bash
# Build all workspace members
cargo build

# Build release version
cargo build --release

# Build specific crate
cargo build -p dash-spv
```

### FFI Library Build
```bash
# Build iOS libraries for key-wallet-ffi
just key-wallet-ffi::build-ios
```

### iOS/macOS Targets
```bash
# Add iOS targets
rustup target add aarch64-apple-ios aarch64-apple-ios-sim x86_64-apple-ios

# Build for specific target
cargo build --release --target aarch64-apple-ios
```

## Test Commands

### Running Tests
```bash
# Run all tests
cargo test

# Run tests with output
cargo test -- --nocapture

# Run specific test
cargo test test_name

# Run tests for specific crate
cargo test -p dash-spv

# Run comprehensive test suite
just test
```

### Just Recipes
```bash
# List every recipe, crates' `<crate>::<recipe>` ones included
just

# Run the lints and checks
just lint check doc msrv deny

# Run test groups under cargo-llvm-cov and print a summary
just coverage core wallet
```

Recipes need just 1.47 or newer, the first with the `[env]` attribute.
`test`, `coverage` and `gha::verify-groups` also need PyYAML.

### Integration Tests (dashd)

The `dash-spv` and `dash-spv-ffi` crates include integration tests that run against a real `dashd` regtest node. These tests cover SPV sync, wallet operations, restarts, disconnections, and transactions.

**Setup:** `contrib/setup-dashd.py` downloads the dashd binary and regtest blockchain test data, caching them in `~/.rust-dashcore-test/`, and checks the dashd archive against the release's `SHA256SUMS.asc` before extracting (a mismatch or a missing entry stops it). `just dash-spv::test` runs it for you; before running `cargo test` directly, load the environment variables it outputs. Always do one or the other before testing `dash-spv` or `dash-spv-ffi` — integration tests catch critical bugs (restart, resync, disconnection) that unit tests miss.

```bash
eval $(just dash-spv::dashd)
```

**Running:** Always run with integration tests enabled after setting up dashd. Do not use `SKIP_DASHD_TESTS=1`. The recipes keep failed tests' logs in `target/dashd-test-logs` unless `DASHD_TEST_RETAIN_DIR` says otherwise.
```bash
just dash-spv::test
python3 contrib/setup-dashd.py -- cargo test -p dash-spv-ffi --test dashd_sync
```

**Debugging:** When tests fail, check the retained logs at the path specified by `DASHD_TEST_RETAIN_DIR`. Each test creates a subdirectory with SPV logs (`spv/logs/run.log`) and dashd data.
- `DASHD_TEST_LOG=1` — enable per-test console logging (use with `--nocapture`)
- `DASHD_TEST_RETAIN_ALWAYS=1` — retain even on success
- `just dash-spv::test-log` sets both, `just dash-spv::logs` lists the SPV logs

**Key files:**
- `dash-spv/tests/dashd_sync/` — test modules (basic, restart, disconnect, transaction)
- `dash-spv-ffi/tests/dashd_sync/` — FFI test modules (basic, restart, transaction, callback)
- `dash-spv/src/test_utils/` — shared infrastructure (`DashdTestContext`, `DashCoreNode`)
- `.github/ci-groups.yml` — CI test group definitions (`spv` and `ffi` groups run dashd tests)

## Development Commands

### Linting and Formatting
```bash
# Format code
cargo fmt

# Check formatting
cargo fmt --check

# Run clippy
cargo clippy --all-features --all-targets -- -D warnings
```

### Documentation
```bash
# Build documentation
cargo doc --all-features

# Build and open documentation
cargo doc --open
```

## Key Features

### Dash-Specific Features
- **InstantSend (IX)**: Instant transaction confirmation
- **ChainLocks**: Additional blockchain security via LLMQ
- **Masternodes**: Support for masternode operations
- **Quorums**: Long-Living Masternode Quorums (LLMQ)
- **Special Transactions**: DIP2/DIP3 special transaction types
- **Deterministic Masternode Lists**: DIP3 masternode system
- **X11 Mining Algorithm**: Dash's proof-of-work algorithm

### Architecture Highlights
- **Workspace-based**: Multiple crates with clear separation of concerns
- **Async/Await**: Modern async Rust throughout
- **FFI Support**: C and Swift bindings for cross-platform usage
- **Comprehensive Testing**: Unit, integration, and fuzz testing
- **MSRV**: `rust-version` in the workspace `Cargo.toml`

## Code Style Guidelines

### Important Constraints
- **No Hardcoded Values**: Never hardcode network parameters, addresses, or keys
- **Error Handling**: Use proper error types (thiserror) and propagate errors appropriately
- **Async Code**: Use tokio runtime for async operations
- **Memory Safety**: Careful handling in FFI boundaries
- **Feature Flags**: Use conditional compilation for optional features

### Testing Requirements
- Write unit tests for new functionality
- Integration tests for network operations
- Test both mainnet and testnet configurations
- Use proptest for property-based testing where appropriate

### Git Workflow
- Default branch: `dev` (active development, target for new PRs)
- Stable branch: `master` (tracks the latest release)
- Release branches: `chore/release-vX.Y.Z` (short-lived, cut from `dev` per release, merged into `master` and tagged)
- `CHANGELOG.md` is written when a release is cut. Do not edit it in feature PRs. CI fails a PR that touches it unless it carries the `release` label.

## Current Status

The project is actively developing:
- FFI bindings improvements
- Support for Dash Core versions 0.18.0 - 0.23.x

## Security Considerations

- This library is NOT suitable for consensus-critical code
- Always validate inputs from untrusted sources
- Use secure random number generation for keys
- Never log or expose private keys
- Be careful with FFI memory management

## API Stability

The API is currently unstable (version 0.x.x). Breaking changes may occur in minor version updates. Production use requires careful version pinning.

## Known Limitations

- Cannot replicate exact consensus behavior of Dash Core
- Not suitable for mining or consensus validation
- FFI bindings have limited error propagation
- Some Dash Core RPC methods not yet implemented
