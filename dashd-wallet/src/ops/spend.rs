use std::collections::{BTreeMap, BTreeSet};

use dash_consensus::TxRef;
use dash_consensus::primitives::TxHash;
use dashd_wallet_api::{
    Amount, CoinControl, Created, FeeLimits, FeeReason, KeyUse, Recipient, SpendOps, WalletChain,
};

use crate::ledger::Sent;
use crate::ops::Ops;
use crate::{Result, spend};

impl Ops<'_> {
    fn node(&self) -> &dyn WalletChain {
        &*self.wallet.chain
    }
}

impl SpendOps for Ops<'_> {
    fn create_transaction(
        &mut self,
        recipients: &[Recipient],
        control: &CoinControl,
        sign: Option<KeyUse>,
    ) -> Result<Created> {
        let settings = *self.state.settings();
        spend::create_transaction(self, &settings, recipients, control, sign)
    }

    fn fund_transaction(
        &mut self,
        template: TxRef,
        change_pos: Option<u32>,
        subtract_fee: &BTreeSet<u32>,
        control: &CoinControl,
        lock_unspents: bool,
    ) -> Result<Created> {
        let settings = *self.state.settings();
        spend::fund_transaction(
            self,
            &settings,
            &template,
            change_pos,
            subtract_fee,
            control,
            lock_unspents,
        )
    }

    fn commit_transaction(
        &mut self,
        tx: TxRef,
        values: BTreeMap<String, String>,
        order_form: Vec<(String, String)>,
    ) -> Result<TxHash> {
        let sent = Sent {
            values,
            order_form,
        };
        self.state.commit(&tx, sent)
    }

    fn submit_now(&mut self) -> Result<()> {
        self.state.check()?;
        let notices = self.state.commit_writes()?;
        self.wallet.keep_notices(notices);
        Ok(())
    }

    fn minimum_fee_rate(&self, control: &CoinControl) -> (Amount, FeeReason) {
        spend::minimum_fee_rate(self.state.settings(), self.node(), control)
    }

    fn max_signed_size(&self, tx: &TxRef) -> Option<u32> {
        spend::max_signed_size(self, tx.raw(), None).and_then(|size| size.try_into().ok())
    }

    // Core: wallet/wallet.h:91-118
    fn fee_limits(&self) -> FeeLimits {
        let settings = self.state.settings();
        FeeLimits {
            wallet_min_fee: settings.min_fee,
            max_tx_fee: settings.max_tx_fee,
            fallback_allowed: settings.fallback_fee != 0,
            discard_rate: spend::discard_rate(settings, self.node()),
        }
    }
}
