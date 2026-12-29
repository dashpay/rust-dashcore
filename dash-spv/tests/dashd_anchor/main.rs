//! The initial sync's anchor against one regtest dashd (SB15 S9): from genesis on Core's default
//! activation heights (A8), and from anchor packs built from dashd's own headers (A4).
//!
//! Required environment variables, from `eval $(python3 contrib/setup-dashd.py)`:
//! - `DASHD_PATH`: path to dashd binary
//! - `DASHD_TEST_DATA`: the regtest chains (A4 reads `regtest-40000`)
//! - `SKIP_DASHD_TESTS=1`: set to skip these tests

mod setup;
mod tests_anchor;
mod tests_genesis;
