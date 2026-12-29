//! The lines Core's payment checks write as a block connects, besides the errors that name the
//! refused block.

use dash_consensus::Tx;
use dash_consensus::payments::MnRewardEra;
use dash_consensus::subsidy::superblock_payments_limit;
use dash_dml::MnList;
use dash_dml::payments::{BlockReward, MasternodePayee};
use dash_dml::specialtx::trivial::{Destination, extract_destination};
use dash_evo::payments::{GovernanceView as _, PaymentLine, PaymentsParams, SuperblockFault};
use dash_evo::text::tx_to_string;
use dash_params::ChainSetup;
use dash_primitives::TxHash;
use dash_types::Numeric as _;

use super::helper::HelperGov;

/// `CSuperblock::IsValid`'s `gobject` lines and `GetPaymentsLimit`'s, as far as the check came.
// Core: governance/superblock.cpp v24.0.7:163, :269, :285
pub(super) fn log_superblock_check(
    coinbase: &Tx,
    h: u32,
    fault: Option<&SuperblockFault>,
    p: &PaymentsParams,
    gov: &mut HelperGov<'_>,
) {
    if matches!(fault, Some(SuperblockFault::NoSuperblock | SuperblockFault::Height)) {
        return;
    }
    if let Some((hash, payments)) = gov.0.sb_object(h) {
        tracing::debug!(
            target: "gobject",
            "CSuperblock::IsValid -- nOutputs = {}, nPayments = {payments}, hash = {}",
            coinbase.outputs().len(),
            TxHash::from_lendian(hash)
        );
    }
    if matches!(fault, Some(SuperblockFault::TooFewPayments)) {
        return;
    }
    if let Ok(height) = i32::try_from(h)
        && let Ok(limit) = superblock_payments_limit(height, p.subsidy())
    {
        gov.line(PaymentLine::PaymentsLimit {
            height,
            limit,
        });
    }
}

/// `IsBlockPayeeValid`'s line for a paid masternode, or a height below DIP0003 enforcement.
// Core: masternode/payments.cpp v24.0.7:397-398
pub(super) fn log_masternode_paid(h: u32, coinbase: &Tx) {
    tracing::debug!(
        target: "mnpayments",
        "CMNPaymentsProcessor::IsBlockPayeeValid -- Valid masternode payment at height {h}: {}",
        Shown(coinbase)
    );
}

/// [`tx_to_string`], built only when the line is written.
pub(super) struct Shown<'a>(pub(super) &'a Tx);

impl std::fmt::Display for Shown<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&tx_to_string(self.0))
    }
}

/// `GetBlockTxOuts`' `mnpayments` lines and `IsTransactionValid`'s errors, in Core's order.
// Core: masternode/payments.cpp v24.0.7:149, :154, :238, :249-256
pub(crate) fn log_masternode_payee(
    params: &ChainSetup,
    reward: &BlockReward,
    list: &MnList,
    payee: &MasternodePayee,
) {
    let (owed, height) = (&payee.owed, reward.height);
    if reward.era == MnRewardEra::EvoReward
        && let Some(platform) = owed.outputs.first()
    {
        tracing::debug!(
            target: "mnpayments",
            "CMNPaymentsProcessor::GetBlockTxOuts -- MN reward {} reallocated to credit pool",
            platform.value()
        );
    }
    if list.counts().total() == 0 {
        tracing::debug!(
            target: "mnpayments",
            "CMNPaymentsProcessor::GetBlockTxOuts -- no masternode registered to receive a payment"
        );
    }
    if !owed.computed {
        tracing::info!(
            "CMNPaymentsProcessor::IsTransactionValid -- ERROR! Failed to get payees for block at \
             height {height}"
        );
    }
    if let Some(unpaid) = payee.unpaid.and_then(|i| owed.outputs.get(i)) {
        let script = unpaid.script_pubkey().as_bytes();
        let payout = script_address(params, script).map_or_else(
            || {
                format!(
                    "scriptPubKey={}",
                    script.iter().map(|b| format!("{b:02x}")).collect::<String>()
                )
            },
            |address| format!("address={address}"),
        );
        tracing::info!(
            "CMNPaymentsProcessor::IsTransactionValid -- ERROR! Failed to find expected payee \
             {payout} amount={} height={height}",
            unpaid.value()
        );
    }
}

/// `EncodeDestination` of the script's destination, or `None` for a script that has none.
// Core: key_io.cpp:20-45; script/standard.cpp:161-189
pub(super) fn script_address(params: &ChainSetup, script: &[u8]) -> Option<String> {
    let (prefix, hash) = match extract_destination(script) {
        None => return None,
        Some(Destination::PubKeyHash(hash)) => (params.addr_params.pubkey_addr, hash),
        Some(Destination::ScriptHash(hash)) => (params.addr_params.script_addr, hash),
    };
    let address = base58ck::Base58CkString::encode_unbounded(&[&[prefix][..], &hash].concat());
    Some(address.as_str().to_owned())
}

#[cfg(test)]
mod tests {
    use dash_dml::payments::BlockTxOuts;
    use dash_params::{ChainParamsBuilder, Network, Release};
    use dash_primitives::{BlockHash, TxOut};

    use super::*;
    use crate::flush::test_files::logged;

    /// An unpaid output is named by its address, or by its script; a list with nobody to pay is an
    /// error line of its own, and an empty one a debug line.
    #[test]
    fn the_masternode_payee_lines() {
        let regtest = ChainParamsBuilder::new(Network::Regtest, Release::V24_0).build();
        let params = regtest.expect("params");
        let empty = MnList::new(BlockHash::default(), 8, 0);
        let pkh = [&[0x76, 0xa9, 20][..], &[0; 20], &[0x88, 0xac]].concat();
        let outputs =
            vec![TxOut::from_duffs(3, vec![0x6a].into()), TxOut::from_duffs(5, pkh.into())];
        let lines = |era, computed, unpaid| {
            let reward = BlockReward {
                height: 9,
                block_subsidy: 0,
                fee_reward: 0,
                era,
            };
            let payee = MasternodePayee {
                owed: BlockTxOuts {
                    outputs: outputs.clone(),
                    computed,
                },
                unpaid,
            };
            logged(|_| true, || log_masternode_payee(&params, &reward, &empty, &payee)).1
        };
        let of = |f: &str, text: &str| format!("CMNPaymentsProcessor::{f} -- {text}");
        let moved = of("GetBlockTxOuts", "MN reward 3 reallocated to credit pool");
        let nobody = of("GetBlockTxOuts", "no masternode registered to receive a payment");
        let missing = |what: &str, amount: i64| {
            of(
                "IsTransactionValid",
                &format!("ERROR! Failed to find expected payee {what} amount={amount} height=9"),
            )
        };
        assert_eq!(
            lines(MnRewardEra::EvoReward, true, Some(0)),
            [moved, nobody.clone(), missing("scriptPubKey=6a", 3)]
        );
        let address = missing("address=yLKSrCjLQFsfVgX8RjdctZ797d54atPjnV", 5);
        assert_eq!(lines(MnRewardEra::Classic, true, Some(1)), [nobody.clone(), address]);
        let failed = of("IsTransactionValid", "ERROR! Failed to get payees for block at height 9");
        assert_eq!(lines(MnRewardEra::Classic, false, None), [nobody, failed]);
    }
}
