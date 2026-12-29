use dash_evo::cbtx::null_signature;
use dash_primitives::{CoinbaseCommitment, MerkleRoot};

use super::*;

/// The CbTx payload dashd v24.0.0-rc.4 mined at 432 on a default no-masternode regtest chain
/// (`tests/data/mn0-evo-regtest.json`, chain "default"): version 3, both roots null, a null best
/// ChainLock and the first platform reward as the credit pool's balance.
const DASHD_CBTX_432: &str = concat!(
    "0300",                                                             // nVersion 3
    "b0010000",                                                         // nHeight 432
    "0000000000000000000000000000000000000000000000000000000000000000", // merkleRootMNList
    "0000000000000000000000000000000000000000000000000000000000000000", // merkleRootQuorums
    "00",                                                               // bestCLHeightDiff
    "000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000",
    "000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000",
    "442d3a0700000000", // creditPoolBalance 1.21253188
);

fn unhex(s: &str) -> Vec<u8> {
    dash_dml::testkit::replay::unhex(s).expect("hex")
}

/// The null best ChainLock signature is the 96 bytes dashd writes for a default `CBLSSignature`.
#[test]
fn null_chainlock_is_dashds() {
    let dashd = unhex(DASHD_CBTX_432);
    let decoded = CoinbaseCommitment::decode(&mut &dashd[..]).expect("dashd's CbTx");
    let signature = decoded.best_cl_signature().expect("v3");
    assert_eq!(*signature.as_bytes(), null_signature().to_bytes());

    let ours = CoinbaseCommitment::new(
        dash_primitives::CbCommitmentVersion::new(3),
        432_u32.into(),
        MerkleRoot::default(),
        Some(MerkleRoot::default()),
        Some(0),
        Some(dash_pkc::bls::BlsSigBytes::from_bytes(null_signature().to_bytes())),
        Some(121_253_188),
        None,
    );
    let mut bytes = Vec::new();
    ours.encode(&mut bytes);
    assert_eq!(bytes, dashd);
}

/// `CCbTx::nVersion`: V24 counts only with V20; V20 over DIP0008; DIP0008 over version 1.
#[test]
fn cbtx_version_follows_cores_order() {
    let eras = |dip8, v20, v24| Eras {
        dip3: true,
        dip8,
        v20,
        mn_rr: false,
        v24,
    };
    let table = [
        ((false, false, false), 1),
        ((false, false, true), 1),
        ((true, false, false), 2),
        ((true, false, true), 2),
        ((true, true, false), 3),
        ((false, true, false), 3),
        ((true, true, true), 4),
        ((false, true, true), 4),
    ];
    for ((dip8, v20, v24), version) in table {
        assert_eq!(eras(dip8, v20, v24).cbtx_version(), version, "{dip8} {v20} {v24}");
    }
}

const V19: i32 = 100;

/// `CalcCbTxBestChainlock` over a best ChainLock at `best` (signature "best") and a parent
/// reader answering `parent` (signature "parent"): the difference and signature, and how often
/// the parent was read.
fn select(
    best: Option<i32>,
    tip: i32,
    parent: Option<u32>,
) -> (Option<(u32, &'static str)>, usize) {
    let reads = std::cell::Cell::new(0);
    let read = || {
        reads.set(reads.get() + 1);
        Ok::<_, ()>(parent.map(|diff| ("parent", diff)))
    };
    let got = best_chainlock(best.map(|h| (h, &"best")), V19, tip, &read).expect("no fault");
    (got, reads.get())
}

/// E-cl (OD-CP-124 B1): every branch of `CalcCbTxBestChainlock` (`node/miner.cpp:117-170`), with
/// the parent read only after the best-is-the-tip return (OD-CP-125 R3).
#[test]
fn best_chainlock_takes_cores_branches() {
    let tip = 300;
    // :120-124: a best ChainLock below V19 is the null sig.
    assert_eq!(select(Some(V19 - 1), tip, None), (None, 1));
    assert_eq!(select(Some(V19 - 1), tip, Some(4)), (Some((5, "parent")), 1));
    assert_eq!(select(Some(V19), tip, None), (Some(((tip - V19) as u32, "best")), 1));
    // :125-131: the tip's own ChainLock, the parent never read.
    assert_eq!(select(Some(tip), tip, Some(4)), (Some((0, "best")), 0));
    assert_eq!(select(Some(tip), tip, None), (Some((0, "best")), 0));
    // :134-139: a parent CL and no best: carried, one block further back.
    assert_eq!(select(None, tip, Some(4)), (Some((5, "parent")), 1));
    // :143-149: the best older than the parent's: carried.
    assert_eq!(select(Some(tip - 6), tip, Some(4)), (Some((5, "parent")), 1));
    // :150-154: a tie (the parent's own height) takes the best.
    assert_eq!(select(Some(tip - 5), tip, Some(4)), (Some((5, "best")), 1));
    // The best newer than the parent's.
    assert_eq!(select(Some(tip - 2), tip, Some(4)), (Some((2, "best")), 1));
    // :160-166: no parent CL and no best: a null CL.
    assert_eq!(select(None, tip, None), (None, 1));
    // :168-172: no parent CL, the best inserted.
    assert_eq!(select(Some(tip - 7), tip, None), (Some((7, "best")), 1));
}

/// E-cl: Core's `int` differences stored into `uint32_t`. A best ChainLock above the tip (a
/// template on a tip that is not the best chain's) wraps, with or without a parent CL; a parent
/// difference of `UINT32_MAX` plus one wraps to 0.
#[test]
fn best_chainlock_wraps_as_cores_uint32() {
    let tip = 300;
    assert_eq!(select(Some(tip + 2), tip, None), (Some((u32::MAX - 1, "best")), 1));
    assert_eq!(select(Some(tip + 2), tip, Some(4)), (Some((u32::MAX - 1, "best")), 1));
    assert_eq!(select(None, tip, Some(u32::MAX)), (Some((0, "parent")), 1));
}

/// E-cl: a parent read that faults ends the selection with its error, unless the best ChainLock
/// is the tip's.
#[test]
fn best_chainlock_passes_a_parent_fault_on() {
    let fault = || Err::<Option<(&str, u32)>, _>("read");
    assert_eq!(best_chainlock(Some((290, &"best")), V19, 300, &fault), Err("read"));
    assert_eq!(best_chainlock(None, V19, 300, &fault), Err("read"));
    assert_eq!(best_chainlock(Some((300, &"best")), V19, 300, &fault), Ok(Some((0, "best"))));
}

/// The list build's refusals carry `CreateNewBlock`'s throw texts (`node/miner.cpp:234-236`,
/// `:301-302`) with the state's reason; an exception from the build is its own text, which
/// `CreateNewBlock` does not catch or prefix.
#[test]
fn list_build_refusals_are_cores_throws() {
    let invalid = |reason| {
        DmlBuildError::Invalid(dash_consensus::BlockValidationError::new(
            dash_consensus::BlockValidationResult::Consensus,
            reason,
        ))
    };
    assert_eq!(
        list_build_refusal(9, APPLY_THROW, invalid("bad-qc-payload")),
        BlockError::Refused(TemplateError::Failed(
            "CreateNewBlock: quorum commitment does not apply to the masternode list: \
             bad-qc-payload"
                .to_owned()
        ))
    );
    assert_eq!(
        list_build_refusal(9, FINISH_THROW, invalid("bad-shared-collateral-spend")),
        BlockError::Refused(TemplateError::Failed(
            "CreateNewBlock: BuildNewListFromBlock failed: bad-shared-collateral-spend".to_owned()
        ))
    );
    let exception = DmlBuildError::Exception(dash_dml::DmlException::List(
        dash_dml::MnListError::DuplicateInternalId(7),
    ));
    for what in [APPLY_THROW, FINISH_THROW] {
        assert_eq!(
            list_build_refusal(9, what, exception.clone()),
            BlockError::Refused(TemplateError::Failed(
                "AddMN: Can't add a masternode with a duplicate internalId=7".to_owned()
            ))
        );
    }
    let fault = StoreError::inconsistent("a member read");
    assert_eq!(
        list_build_refusal(9, APPLY_THROW, DmlBuildError::Store(fault.clone())),
        BlockError::Fault(format!("BuildNewListFromBlock: {fault}"))
    );
}

#[test]
fn payees_encode_as_cores_destinations() {
    let mainnet = AddrSetup {
        pubkey_addr: 76,
        script_addr: 16,
        secret_key: 204,
        ext_pubkey: [0x04, 0x88, 0xb2, 0x1e],
        ext_secret: [0x04, 0x88, 0xad, 0xe4],
        bip44_idx: 5,
    };
    let hash = "162c5ea71c0b23f5b9022ef047c4a86470a5b070";
    let p2pkh = unhex(&format!("76a914{hash}88ac"));
    let p2sh = unhex(&format!("a914{hash}87"));
    assert_eq!(encode_destination(&p2pkh, &mainnet), "Xci5rLWMqdQDy5uaCDVWEcTi6sfnkmqdUz");
    assert_eq!(encode_destination(&p2sh, &mainnet), "7URtmpd5Eobeu5YNj3WP968WLcDC86Kko6");
    assert_eq!(encode_destination(&[OP_RETURN], &mainnet), "");
}

/// `FillBlockPayments`' closing line joins the masternode outputs with ",".
// Core: v24.0.2 src/masternode/payments.cpp:463-473
#[test]
fn the_closing_payments_line_joins_the_masternode_outputs() {
    let outs = [TxOut::from_duffs(5, vec![0x52].into()), TxOut::from_duffs(-6, vec![0x53].into())];
    let coinbase = Tx::new(Transaction::new(
        SPECIAL_VERSION,
        TxType::CoinbaseCommitment,
        vec![coinbase_input(vec![OP_RETURN])],
        outs.to_vec(),
        0,
        Vec::new(),
    ));
    assert_eq!(
        block_payments_line(7, 11, &outs, &coinbase),
        format!(
            "CMNPaymentsProcessor::FillBlockPayments -- nBlockHeight 7 blockReward 11 \
             voutMasternodePaymentsRet \"CTxOut(nValue=0.00000005, scriptPubKey=52),\
             CTxOut(nValue=0.-0000006, scriptPubKey=53)\" txNew {}",
            mutable_tx_to_string(&coinbase)
        )
    );
    assert_eq!(
        block_payments_line(7, 11, &[], &coinbase),
        format!(
            "CMNPaymentsProcessor::FillBlockPayments -- nBlockHeight 7 blockReward 11 \
             voutMasternodePaymentsRet \"\" txNew {}",
            mutable_tx_to_string(&coinbase)
        )
    );
}
