//! Results that carry the node `warnings`, recorded from Dash Core v24.0.7, which prints one
//! string, and from a Dash Core that prints an array (`tests/data/warnings/README.md`).

use dashcore_rpc_json::{GetBlockchainInfoResult, GetMiningInfoResult, GetNetworkInfoResult};
use serde::Deserialize;

const PRE_RELEASE: &str = "This is a pre-release test build - use at your own risk - do not use for mining or merchant applications";
const NEW_WALLET: &str = "Make sure to encrypt your wallet and delete all non-encrypted backups after you have verified that the wallet works!";

#[derive(Deserialize)]
struct Recording {
    getblockchaininfo: GetBlockchainInfoResult,
    getnetworkinfo: GetNetworkInfoResult,
    getmininginfo: GetMiningInfoResult,
}

#[track_caller]
fn assert_warnings(json: &str, expected: &[&str]) {
    let recording: Recording = serde_json::from_str(json).expect("the recorded results parse");
    assert_eq!(recording.getblockchaininfo.warnings, expected);
    assert_eq!(recording.getnetworkinfo.warnings, expected);
    assert_eq!(recording.getmininginfo.warnings, expected);
}

#[test]
fn a_single_string_reads_as_at_most_one_warning() {
    assert_warnings(include_str!("data/warnings/v24.0.7/none.json"), &[]);
    assert_warnings(include_str!("data/warnings/v24.0.7/new_wallet.json"), &[NEW_WALLET]);
}

#[test]
fn an_array_reads_as_all_warnings() {
    assert_warnings(include_str!("data/warnings/develop/none.json"), &[]);
    assert_warnings(
        include_str!("data/warnings/develop/new_wallet.json"),
        &[PRE_RELEASE, NEW_WALLET],
    );
}
