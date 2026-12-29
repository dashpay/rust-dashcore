use std::collections::HashSet;

use dash_consensus::TxRef;
use dash_consensus::primitives::{OutPoint, TxHash, TxIn};
use dash_signing::key_io::{Destination, hash160};
use dashd_wallet_api::{Amount, IsMine, TxState, WalletKind, WalletTx, flags};

use super::{ANY, address_script};
use crate::Result;
use crate::state::WalletState;
use crate::stored::kind_of;

/// The record of an address that was spent from.
// Core: wallet/walletdb.cpp:1200
const USED: &str = "used";

/// What is known of the transactions so far, for the length of one call.
#[derive(Default)]
pub(crate) struct Trust {
    trusted: HashSet<TxHash>,
    untrusted: HashSet<TxHash>,
}

/// An output of the wallet's.
pub(super) struct Output<'a> {
    pub outpoint: OutPoint,
    pub value: Amount,
    pub script: &'a [u8],
    pub mine: IsMine,
}

impl WalletState {
    pub(super) fn unspent_outputs<'a>(
        &'a self,
        tx: &'a WalletTx,
    ) -> impl Iterator<Item = Output<'a>> + 'a {
        self.outputs_of(tx).filter(|output| !self.is_spent(&output.outpoint))
    }

    pub(super) fn outputs_of<'a>(
        &'a self,
        tx: &'a WalletTx,
    ) -> impl Iterator<Item = Output<'a>> + 'a {
        let txid = tx.tx.txid();
        (0..).zip(tx.tx.outputs()).filter_map(move |(n, output)| {
            let script = output.script_pubkey().as_bytes();
            let mine = self.is_mine(script);
            (!mine.is_empty()).then(|| Output {
                outpoint: OutPoint::new(txid, n),
                value: output.value(),
                script,
                mine,
            })
        })
    }

    /// `InputIsMine`.
    // Core: wallet/receive.cpp:13
    pub(super) fn input_is_mine(&self, input: &TxIn) -> IsMine {
        let from = self.ledger().get(&input.prevout().txid());
        let output =
            from.and_then(|from| from.tx.tx.outputs().get(input.prevout().index() as usize));
        output.map_or(IsMine::empty(), |o| self.is_mine(o.script_pubkey().as_bytes()))
    }

    /// `IsTxLockedByInstantSend`, asked anew each time: Core remembers a lock until somebody asks it
    /// for the transaction's ChainLock, so its answer depends on what was called before.
    // Core: wallet/wallet.cpp:4146
    pub fn is_instant_locked(&self, txid: &TxHash) -> bool {
        self.chain().is_instant_send_locked(txid)
    }

    /// `CachedTxIsTrusted`: confirmed or locked, or the wallet's own payment out of such, in the
    /// mempool like all that it depends on.
    // Core: wallet/receive.cpp:257
    pub fn is_trusted(&self, tx: &WalletTx, known: &mut Trust) -> bool {
        let txid = tx.tx.txid();
        if known.trusted.contains(&txid) {
            return true;
        }
        match self.trusted_with_parents(tx, known) {
            Some(all) => known.trusted.extend(all),
            None => drop(known.untrusted.insert(txid)),
        }
        known.trusted.contains(&txid)
    }

    /// `tx` and the unconfirmed transactions it depends on, if each of them can be trusted.
    fn trusted_with_parents(&self, tx: &WalletTx, known: &Trust) -> Option<HashSet<TxHash>> {
        let mut found = HashSet::from([tx.tx.txid()]);
        let mut todo = vec![tx];
        while let Some(tx) = todo.pop() {
            let txid = tx.tx.txid();
            let depth = self.depth(&tx.state);
            if known.untrusted.contains(&txid) || depth < 0 {
                return None;
            }
            if depth > 0 || self.is_instant_locked(&txid) {
                continue;
            }
            if !self.coins().rules.spend_zero_conf_change
                || self.debit(&tx.tx, ANY) <= 0
                || tx.state != TxState::InMempool
            {
                return None;
            }
            for input in tx.tx.inputs() {
                let from = input.prevout().txid();
                let parent = self.ledger().get(&from)?;
                if self.input_is_mine(input) != IsMine::SPENDABLE {
                    return None;
                }
                if !known.trusted.contains(&from) && found.insert(from) {
                    todo.push(&parent.tx);
                }
            }
        }
        Some(found)
    }

    fn avoids_reuse(&self) -> bool {
        self.flags() & flags::AVOID_REUSE != 0
    }

    /// With `avoid_reuse`, marks the addresses that the inputs were paid to as used.
    // Core: wallet/wallet.cpp:1094-1104, :1045
    pub fn mark_reused(&mut self, tx: &TxRef) -> Result<()> {
        if !self.avoids_reuse() {
            return Ok(());
        }
        for input in tx.inputs() {
            let from = self.ledger().get(&input.prevout().txid());
            let output =
                from.and_then(|from| from.tx.tx.outputs().get(input.prevout().index() as usize));
            let address = output.and_then(|o| address_script(o.script_pubkey().as_bytes()));
            if let Some(address) = address
                && !self.is_mine(&address).is_empty()
                && self.dest_data(&address, USED).is_none()
            {
                self.put_dest_data(&address, USED, Some(b"1"))?;
            }
        }
        Ok(())
    }

    /// `IsSpentKey`: the address was spent from, or in a legacy wallet the address of one of the
    /// script's keys.
    // Core: wallet/wallet.cpp:1063
    pub(super) fn is_reused(&self, script: &[u8]) -> bool {
        let used = |address: &[u8]| self.dest_data(address, USED).is_some();
        let Some(address) = address_script(script) else {
            return false;
        };
        if used(&address) {
            return true;
        }
        kind_of(self.flags()) == WalletKind::Legacy
            && self.solving_data(script).is_some_and(|data| {
                let mut keys = data.pubkeys.iter();
                keys.any(|key| used(&Destination::PkHash(hash160(&key.pubkey)).script()))
            })
    }

    /// Whether a coin with this script is left out when used addresses are to be avoided.
    pub(super) fn is_avoided(&self, script: &[u8], avoid_reuse: bool) -> bool {
        avoid_reuse && self.avoids_reuse() && self.is_reused(script)
    }
}
