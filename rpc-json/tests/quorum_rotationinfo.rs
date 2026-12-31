use dashcore_rpc_json::QuorumRotationInfo;
use serde_json::json;

#[test]
fn quorum_rotation_info_reads_core_field_names_with_and_without_extra_share() {
    let block_hash = "000008ca1832a4baf228eb1553c03d3a2c8e02399550dd6ea8d65cec3ef23d2e";
    let deleted = "9a8cfd0e5fa3a7467b81a5a2fa41e40f7981591cfb62d86e35db37962c128bb0";
    let snapshot = |skip_list: &[i32]| {
        json!({
            "activeQuorumMembers": [true, false],
            "mnSkipListMode": 1,
            "mnSkipList": skip_list
        })
    };
    let diff = |deleted_mns: &[&str]| {
        json!({
            "nVersion": 1,
            "baseBlockHash": block_hash,
            "blockHash": block_hash,
            "cbTxMerkleTree": "0100000001",
            "cbTx": "03000500",
            "deletedMNs": deleted_mns,
            "mnList": [],
            "deletedQuorums": [],
            "newQuorums": [],
            "merkleRootMNList": "00".repeat(32),
            "merkleRootQuorums": "00".repeat(32),
            "quorumsCLSigs": []
        })
    };
    let mut response = json!({
        "extraShare": false,
        "quorumSnapshotAtHMinusC": snapshot(&[]),
        "quorumSnapshotAtHMinus2C": snapshot(&[300, -299]),
        "quorumSnapshotAtHMinus3C": snapshot(&[3]),
        "mnListDiffTip": diff(&[deleted]),
        "mnListDiffH": diff(&[]),
        "mnListDiffAtHMinusC": diff(&[]),
        "mnListDiffAtHMinus2C": diff(&[]),
        "mnListDiffAtHMinus3C": diff(&[]),
        "lastCommitmentPerIndex": [{
            "version": 4,
            "llmqType": 103,
            "quorumHash": block_hash,
            "quorumIndex": 1,
            "signersCount": 4,
            "signers": "0f",
            "validMembersCount": 4,
            "validMembers": "0f",
            "quorumPublicKey": "01".repeat(48),
            "quorumVvecHash": "02".repeat(32),
            "quorumSig": "03".repeat(96),
            "membersSig": "04".repeat(96)
        }],
        "quorumSnapshotList": [],
        "mnListDiffList": []
    });

    let info: QuorumRotationInfo =
        serde_json::from_value(response.clone()).expect("without extra share");
    assert_eq!(info.quorum_snapshot_at_h_minus_2c.mn_skip_list, [300, -299]);
    assert_eq!(info.quorum_snapshot_at_h_minus_3c.mn_skip_list, [3]);
    assert_eq!(info.mn_list_diff_tip.deleted_mns, [deleted.parse().unwrap()]);
    let commitment = &info.last_commitment_per_index[0];
    assert_eq!(commitment.quorum_index, 1);
    assert_eq!(commitment.signers, [0x0f]);
    assert_eq!(commitment.valid_members, [0x0f]);
    assert_eq!(commitment.quorum_public_key, [1; 48]);
    assert_eq!(commitment.quorum_vvec_hash, [2; 32]);
    assert_eq!(commitment.quorum_sig, [3; 96]);
    assert_eq!(commitment.members_sig, [4; 96]);
    assert_eq!(info.quorum_snapshot_at_h_minus_4c, None);
    assert_eq!(info.mn_list_diff_at_h_minus_4c, None);

    response["extraShare"] = json!(true);
    response["quorumSnapshotAtHMinus4C"] = snapshot(&[4]);
    response["mnListDiffAtHMinus4C"] = diff(&[deleted]);
    let info: QuorumRotationInfo = serde_json::from_value(response).expect("with extra share");
    assert_eq!(info.quorum_snapshot_at_h_minus_4c.unwrap().mn_skip_list, [4]);
    assert_eq!(info.mn_list_diff_at_h_minus_4c.unwrap().deleted_mns, [deleted.parse().unwrap()]);
}
