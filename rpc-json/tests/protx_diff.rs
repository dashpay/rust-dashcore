use dashcore_rpc_json::MasternodeDiff;
use serde_json::json;

#[test]
fn protx_diff_reads_blocks_from_before_the_merkle_roots() {
    let block_hash = "000008ca1832a4baf228eb1553c03d3a2c8e02399550dd6ea8d65cec3ef23d2e";
    let root = "00".repeat(32);
    let mut diff = json!({
        "nVersion": 1,
        "baseBlockHash": block_hash,
        "blockHash": block_hash,
        "cbTxMerkleTree": "0100000001",
        "cbTx": "01000000",
        "deletedMNs": [],
        "mnList": [],
        "deletedQuorums": [],
        "newQuorums": [],
        "quorumsCLSigs": []
    });
    let before_dip3: MasternodeDiff =
        serde_json::from_value(diff.clone()).expect("block before DIP3");
    assert_eq!(before_dip3.merkle_root_mn_list, None);
    assert_eq!(before_dip3.merkle_root_quorums, None);

    diff["merkleRootMNList"] = json!(root);
    let version_1: MasternodeDiff =
        serde_json::from_value(diff.clone()).expect("version 1 of the coinbase payload");
    assert_eq!(version_1.merkle_root_mn_list, Some(vec![0; 32]));
    assert_eq!(version_1.merkle_root_quorums, None);

    diff["merkleRootQuorums"] = json!(root);
    let version_2: MasternodeDiff =
        serde_json::from_value(diff).expect("version 2 of the coinbase payload");
    assert_eq!(version_2.merkle_root_quorums, Some(vec![0; 32]));
    assert_eq!(serde_json::to_value(version_2).unwrap()["merkleRootQuorums"], json!(root));
}
