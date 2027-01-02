# AGENTS.md

Conventions for anyone changing this repository, human or coding agent. It lists only what the code and the linters don't already tell you. Crates with their own rules carry a nested `AGENTS.md` (`dash-spv/`, `key-wallet/`).

## Repo map

Workspace members, as listed in the root `Cargo.toml` (package name in brackets where it differs):

- `dash/` (`dashcore`): protocol types, serialization, scripts, addresses, P2P messages, masternode lists.
- `crypto/` (`dashcore-crypto`): cryptographic primitives shared by the other crates.
- `dash-network/`: the `Network` enum and its parameters (magic bytes, ports, activation heights).
- `hashes/` (`dashcore_hashes`): Dash hash newtypes and the X11 engine over the hash functions of `bitcoin_hashes`.
- `internals/` (`dashcore-private`): internal macros and helpers.
- `key-wallet/`: HD keys, accounts, address pools and transaction checking.
- `key-wallet-manager/`: multi-wallet management, events and the `WalletInterface` that `dash-spv` drives.
- `dash-spv/`: the SPV client (network, storage, sync).
- `dash-network-seeds/`: masternode seed lists, refreshed weekly by CI.
- `masternode-seeds-fetcher/`: the tool that fetches those seed lists.
- `dash-spv-bench/`: sync benchmark harness for `dash-spv`.
- `git-state/`: proc macros exposing the git state at compile time.
- `rpc-client/` (`dashcore-rpc`), `rpc-json/` (`dashcore-rpc-json`): Dash Core JSON-RPC client and its types. The client's tests run against a regtest `dashd`.
- `fuzz/` (`dash-fuzz`): honggfuzz targets.

Outside the workspace, `contrib/` holds scripts.

This library is not consensus code. It cannot replicate Dash Core's consensus behavior exactly.

## Commands

- `just` lists every recipe, including crate recipes such as `just dash-spv::test`. It needs just 1.47+.
- `just check` is the gate before every commit and PR. It runs all pre-commit hooks including the push stage: rustfmt, typos, actionlint, file checks and clippy in three profiles with `-D warnings`. Without just: `pre-commit run --all-files --hook-stage pre-push`. It does not run the `commit-msg` hook, which checks commit subject length on `git commit`.
- `just doc` and `just msrv` run the documentation and MSRV checks CI runs.
- Targeted tests: `cargo test -p <crate> --lib <name>`. Drop `--lib` only when you need doc tests or `tests/` integration tests.
- `just test [crates]` runs the tests of the given crates, or of every tested crate. CI tests only the crates a pull request changes and those that depend on them, on Ubuntu. See [CI tiers](#ci-tiers). A crate CI must not test goes in `untested_crates` in `mod.just`.

### dashd integration tests

`dash-spv` has integration tests against a real regtest `dashd`. They catch restart, resync and disconnect bugs that unit tests miss, so run them for a change that can affect sync, networking, storage or wallet behavior. Never set `SKIP_DASHD_TESTS=1`.

- `just dash-spv::test [args]` downloads `dashd` and the regtest chains (cached in `~/.rust-dashcore-test/`) and runs the `dash-spv` tests against them.
- To call cargo directly, load the environment first: `eval $(python3 contrib/setup-dashd.py)`.
- `DASHD_TEST_RETAIN_DIR=<dir>` keeps the data of failed tests. The just recipes default it to `target/dashd-test-logs`. Each test gets a directory with its SPV log at `spv/logs/run.log`.
- `DASHD_TEST_LOG=1` (with `--nocapture`) prints the logs, `DASHD_TEST_RETAIN_ALWAYS=1` also keeps passing tests. `just dash-spv::test-log` sets both.

## CI tiers

- A pull request runs pre-commit with clippy, the docs build and the Ubuntu tests of the affected crates. A changed `Cargo.toml` adds the dependency audit, the MSRV check and `gha::check-crates`. A changed file with platform-specific code (`cfg(unix)`, `target_arch`, `std::os`) adds clippy on Windows and the tests on Ubuntu ARM, macOS and Windows.
- Most dependency bumps name no platform, so a pull request tests them on Ubuntu only and `Nightly` tests them on the other platforms.
- A push to `dev` runs the same checks and the Ubuntu tests for every crate. It is the first to report source that needs a Rust newer than the MSRV, or a dependency feature its own crate does not enable, unless the manifest changed too.
- `Nightly` adds the tests on the other platforms, the sanitizers, the doc tests, and pre-commit on every platform. It opens an issue when it fails on `dev`. A release PR runs the same jobs.
- To run every job on your branch, for example for a risky concurrency change or a bump of a dependency that compiles native code, start the CI by hand: `gh workflow run rust.yml --ref <branch>`.
- Two lists in `.github/scripts/affected_crates.py` need manual upkeep, and CI skips tests without failing when an entry is missing. Add a file that behaves differently per platform without naming one to `PLATFORM_FILES`. Add a workflow or script under `.github/` that the tests depend on to the exceptions in `IGNORED`.

## Branches and releases

- Branch from `dev` and open every PR except a release against `dev`. This includes fixes and docs.
- `master` holds the latest release and takes only release PRs. Don't target a release branch.
- To release, maintainers first merge the previous release's open `dev` PR, then cut a `chore/release-vX.Y.Z` branch from `dev`, run `git merge -s ours origin/master` so the PR merges into `master` without conflicts, set `X.Y.Z` in `Cargo.toml` if `dev` is on another version, add the `## X.Y.Z - YYYY-MM-DD` changelog section and open a PR into `master` with the `release` label. `Release Check` requires that section and a version above the latest tag, and rejects a PR an earlier release already lists or a changelog that drops a section `master` has. Merge with a merge commit, not a squash. The `Release` workflow then waits for approval in the `release` environment, tags `vX.Y.Z`, publishes the GitHub release and opens the PR that brings the changelog to `dev`, bumping `dev` to the next minor version unless it is already past the release.
- A patch release is cut from `master` instead, cherry-picks fixes already merged into `dev` and sets its version in `Cargo.toml`. Fixing on `dev` first keeps everything `master` has on `dev`, which is what makes `-s ours` safe. If the previous release's `dev` PR is still open, `dev` is behind the patch and the job that opens the `dev` PR fails until it is merged and the job is rerun.
- `CHANGELOG.md` is written from the merged PR titles when a release is cut. Don't edit it in a feature PR: CI fails a PR that touches it unless it carries the `release` label.

## Rust code style

- Put every `use` at the top of its module. Only `mod` starts a new scope, so inside `#[cfg(test)] mod tests` the imports go at the top of `tests`. Never write a `use` inside a function, closure or block.
- Don't write a fully qualified path to avoid an import. Write `use std::ptr;` and `ptr::null()`, not `std::ptr::null()`. A single qualifier is fine: a module or crate name (`ptr::null()`, `hex_conservative::decode_to_vec()`) or an imported type (`Foo::new()`).
- Delete dead code instead of adding `#[allow(dead_code)]`. Git history keeps it. When a lint must be silenced, use `#[expect(lint, reason = "...")]` over `#[allow]`.
- Give new items the most restrictive visibility that compiles: private, then `pub(super)` or `pub(crate)`, `pub` only when the item is public API.
- Write numeric literals without type suffixes (`[2; 20]`, not `[2u8; 20]`) unless the compiler needs one.
- No `unwrap`, `expect`, `panic!` or `unreachable!` in library code. Return an error, using the crate's `thiserror` error types. Tests may unwrap.
- `dash-spv` denies `std::sync::Mutex` and `std::sync::RwLock` (`dash-spv/clippy.toml`). Use `tokio::sync::Mutex` and `tokio::sync::RwLock`.
- Take network parameters from `dash-network` instead of hardcoding them. Never log private keys or seeds.
- Reuse before you add. Search for an existing function, type or test helper first, and extend it with a parameter rather than writing a near copy.
- Fix the root cause, not the symptom. Keep the diff to what the change needs, and put a refactor it depends on in its own commit.

## Comments and docs

- Default to no comment. Write one only for a *why* the code cannot show: a hidden constraint, a subtle invariant, a workaround, behavior that would surprise a reader. Never narrate *what* the code does.
- No history in code: no previous implementations, fixed bugs, issue or PR numbers, callers, or the current task. That belongs in the commit message and the PR.
- One line is normal, three is the ceiling. Before writing a block, try a clearer name or a smaller function instead. Make each point once, not on the struct, the field and the test.
- A doc comment starts with what the item does or returns ("Returns ...", "Whether ..."). The reason follows in its own sentence.
- Short sentences, one idea each, plain subject-verb-object order. Use real identifiers, not private shorthand or vague pronouns.
- When your change makes a nearby comment untrue, fix that comment. Don't remove unrelated comments.
- No new emojis, no capitals for emphasis, no line-number references, no "now returns" phrasing.

```rust
// Bad: dense, abstract, the point is buried.
/// Whether the diff not taken is wrong whatever our state: it contradicts
/// itself or the header that commits to it. Any other refusal can be a
/// gap or bug of ours, or depend on our own state, such as the base list
/// the diff is applied to or the network's activation heights.

// Good: the point first, then the reason, in plain sentences.
/// Whether the refusal proves the peer sent a bad diff. Only a diff that contradicts
/// itself or its block header does. Any other refusal can come from our side, such as
/// a stale base list or wrong activation heights.
```

## Tests

- Every fix comes with a regression test that fails without it.
- Before adding a `#[test]`, look for an existing test with the same setup and extend it.
- Test through the public API. Don't set internal fields or states by hand: a test that builds a state production never reaches proves nothing.
- Reuse the existing helpers before writing new ones. Each crate keeps them in `src/test_utils/` behind its `test-utils` feature (`dashcore`, `dashcore-rpc`, `key-wallet`, `key-wallet-manager`, `dash-spv`).
- Never skip or delete a failing test. `#[ignore]` needs a comment linking the issue that tracks the failure.

## Commits and pull requests

- Use Conventional Commits for commit subjects and PR titles. CI (`.github/workflows/pr-title.yml`) allows `build`, `chore`, `ci`, `docs`, `feat`, `fix`, `perf`, `refactor` and `test`. Add the crate as scope (`fix(dash-spv): ...`) and `!` for a breaking change (`feat(key-wallet)!: ...`).
- Keep a subject or title around 50 characters and never over 72, counting the `type(scope): ` prefix. Say the one thing the change does. The how and why go in the body.
- Put identifiers in backticks: ``fix(dash-spv): handle `None` in `process_block` ``.
- Don't hard-wrap commit body paragraphs. Write each as one line and separate them with blank lines.
- One concern per PR. Split an unrelated fix or refactor into its own PR.
- The PR title becomes the changelog entry, so it must describe the change for a reader of the release notes.
- The PR body (the `--body` of `gh pr create`) is a few plain sentences: what was wrong or missing, and what the PR changes. Link the issue it closes. Leave out review transcripts, tables of local runs, lists of commands you ran and the history of the session.
- Open a draft PR while work is unfinished. CI skips a draft: someone with write access starts it from the boxes in the PR's CI comment, once for the current commit or on every push, and marking the PR ready starts it. `rust.yml`, `pre-commit.yml` and `sanitizer.yml` run `Draft Gate` first, so a new job in one of them needs `needs: draft-gate` and its `if`.
- `Draft Gate` also picks the runners. A new Linux x64 job takes `needs.draft-gate.outputs.build-runner`, or `light-runner` if it compiles nothing and needs no Docker or `sudo`. The self-hosted machines are bare Ubuntu, so a job that calls cargo runs `.github/actions/setup-self-hosted` after the checkout, with `build-tools: false` on `light-runner`. The variables `RUNNER_SELFHOSTED_BUILD` and `DASH_LIGHT_RUNNER` name the self-hosted runners. A fork PR, or a job whose variable is unset, gets a GitHub-hosted one.
