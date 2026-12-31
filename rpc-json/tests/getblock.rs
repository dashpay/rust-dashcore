use dashcore_rpc_json::GetBlockResult;
use hex_conservative::DisplayHex;
use serde_json::json;

#[test]
fn getblock_reads_blocks_with_and_without_a_coinbase_payload() {
    let chainwork = "0000000000000000000000000000000000000000000000000000000000000002";
    let merkle_root = "e0028eb9648db56b1ac77cf090b99048a8007e2bb64b68f092c03c7f56a662c7";
    let mut block = json!({
        "hash": "000008ca1832a4baf228eb1553c03d3a2c8e02399550dd6ea8d65cec3ef23d2e",
        "confirmations": 1,
        "height": 0,
        "version": 1,
        "versionHex": "00000001",
        "merkleroot": merkle_root,
        "time": 1417713337,
        "mediantime": 1417713337,
        "nonce": 1096447,
        "bits": "207fffff",
        "difficulty": 4.656542373906925e-10,
        "chainwork": chainwork,
        "nTx": 1,
        "chainlock": false,
        "size": 306,
        "tx": [merkle_root]
    });
    let before_dip3: GetBlockResult =
        serde_json::from_value(block.clone()).expect("block before DIP3");
    assert_eq!(before_dip3.cb_tx, None);
    assert_eq!(before_dip3.chainwork.to_lower_hex_string(), chainwork);
    let serialized = serde_json::to_value(&before_dip3).unwrap();
    assert_eq!(serialized.get("cbTx"), None);
    assert_eq!(serialized["versionHex"], "00000001");
    assert_eq!(serde_json::from_value::<GetBlockResult>(serialized).unwrap(), before_dip3);

    block["cbTx"] = json!({
        "version": 2,
        "height": 432,
        "merkleRootMNList": "00".repeat(32),
        "merkleRootQuorums": "00".repeat(32)
    });
    let with_payload: GetBlockResult =
        serde_json::from_value(block.clone()).expect("block from DIP3");
    assert_eq!(with_payload.cb_tx.map(|cb_tx| (cb_tx.version, cb_tx.height)), Some((2, 432)));

    block["cbTx"] = json!({"version": 1, "height": 7000, "merkleRootMNList": "00".repeat(32)});
    let version_1: GetBlockResult =
        serde_json::from_value(block).expect("version 1 of the coinbase payload");
    let serialized = serde_json::to_value(version_1).unwrap();
    assert_eq!(
        serialized["cbTx"],
        json!({"version": 1, "height": 7000, "merkleRootMNList": "00".repeat(32)})
    );
}
