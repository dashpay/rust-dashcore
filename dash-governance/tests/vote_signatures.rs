//! US-GOV-04: the two hashes a masternode's voting key signs, on votes real wallets made. Testnet's
//! votes sign `GetSignatureHash()`; every other network's sign the message of
//! `GetSignatureString()` (Core: v24.0.7 src/governance/vote.cpp:166-190).

use std::collections::BTreeMap;

use dash_coreimport::netstate::governance;
use dash_governance::vote;
use dash_params::Network;

mod common;

use common::{params_of, stored_vote, unhex};

const DATA: &str = env!("CARGO_MANIFEST_DIR");

/// The 33 votes of a testnet node's `governance.dat`, against the masternode list in that file.
#[test]
fn testnet_votes_sign_the_hash() {
    let dat = std::fs::read(format!(
        "{DATA}/../dash-coreimport/tests/data/flatfiles/v24.0.0-rc.3/oracle-testnet/governance.dat"
    ))
    .expect("the file");
    let store = governance::parse(&dat, dash_network::Network::Testnet).expect("Core's file").value;
    let (testnet, mainnet) = (params_of(Network::Testnet3), params_of(Network::Main));
    let mut outcomes = BTreeMap::new();
    for stored in store.objects.values().flat_map(|o| &o.vote_file.votes) {
        let v = stored_vote(stored);
        assert!(vote::is_valid(&v, &store.mn_list, true, v.time(), &testnet), "{stored:?}");
        assert!(!vote::is_valid(&v, &store.mn_list, true, v.time(), &mainnet), "{stored:?}");
        *outcomes.entry(vote::outcome_to_string(vote::outcome(&v))).or_insert(0) += 1;
    }
    assert_eq!(outcomes, BTreeMap::from([("no", 20), ("yes", 13)]));
}

/// Twelve votes of a mainnet proposal, with their masternodes' voting keys from the same node's
/// masternode list (`dash-consensus/tests/data/governance/PROVENANCE.md`).
#[test]
fn mainnet_votes_sign_the_message() {
    let text = std::fs::read_to_string(format!(
        "{DATA}/../dash-consensus/tests/data/governance/p2p-mainnet-votes.json"
    ))
    .expect("the file");
    let json: serde_json::Value = serde_json::from_str(&text).expect("JSON");
    let (testnet, mainnet) = (params_of(Network::Testnet3), params_of(Network::Main));
    let mut outcomes = BTreeMap::new();
    for entry in json["votes"].as_array().expect("votes") {
        let field = |name: &str| unhex(entry[name].as_str().expect("hex"));
        let v = vote::decode_network(&field("vote")).expect("a vote");
        let key_id: [u8; 20] = field("voting_key_id").try_into().expect("20 bytes");
        assert!(vote::check_voting_signature(&v, &key_id, &mainnet), "{entry}");
        assert!(!vote::check_voting_signature(&v, &key_id, &testnet), "{entry}");
        *outcomes.entry(vote::outcome_to_string(vote::outcome(&v))).or_insert(0) += 1;
    }
    assert_eq!(outcomes, BTreeMap::from([("abstain", 4), ("no", 4), ("yes", 4)]));
}
