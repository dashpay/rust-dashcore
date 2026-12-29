//! `FundTransaction`.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

use dash_coinjoin::inouts::sort_bip69;
use dash_consensus::primitives::{Transaction, TxOut};
use dash_consensus::{Tx, TxRef};
use dashd_wallet_api::{CoinControl, Created, Recipient, WalletError, WalletOps};

use super::Settings;
use super::create::{create, failed};

/// `FundTransaction`: `template` with the inputs it lacks, and change at `change_pos` or, without
/// one, in BIP69 order. The outputs in `subtract_fee` pay the fee; without a `change_pos` they are
/// counted in BIP69 order too.
// Core: wallet/spend.cpp:1224-1303
pub fn fund_transaction(
    ops: &mut dyn WalletOps,
    settings: &Settings,
    template: &TxRef,
    change_pos: Option<u32>,
    subtract_fee: &BTreeSet<u32>,
    control: &CoinControl,
    lock_unspents: bool,
) -> Result<Created, WalletError> {
    let mut tx = template.raw().clone();
    if change_pos.is_none() {
        sort_bip69(&mut tx);
    }
    let recipients: Vec<Recipient> = (0..)
        .zip(tx.outputs())
        .map(|(index, out)| Recipient {
            script: out.script_pubkey().as_bytes().to_vec(),
            amount: out.value(),
            subtract_fee: subtract_fee.contains(&index),
            platform: false,
        })
        .collect();

    let mut control = control.clone();
    let mut coins: BTreeMap<_, _> =
        tx.inputs().iter().map(|input| (input.prevout(), None)).collect();
    ops.chain().find_coins(&mut coins);
    for input in tx.inputs() {
        let outpoint = input.prevout();
        if ops.txo(&outpoint).is_none() {
            let Some(coin) = coins.get(&outpoint).cloned().flatten() else {
                return Err(failed("Unable to find UTXO for external input"));
            };
            let out = TxOut::from_duffs(coin.value, coin.script.into());
            control.external_txouts.insert(outpoint, out);
        }
        control.selected_inputs.insert(outpoint);
    }

    let payload = tx.extra_payload().len();
    let created = create(ops, settings, &recipients, change_pos, &control, None, payload)?;

    // The outputs only change in value, and in the change among them.
    let funded = created.tx.raw();
    let mut inputs = tx.inputs().clone();
    for input in funded.inputs() {
        if !control.selected_inputs.contains(&input.prevout()) {
            inputs.push(input.clone());
        }
        if lock_unspents {
            ops.lock_coin(&input.prevout(), false)?;
        }
    }
    let tx = Transaction::new(
        tx.version(),
        tx.tx_type(),
        inputs,
        funded.outputs().clone(),
        tx.lock_time(),
        tx.extra_payload().clone(),
    );
    Ok(Created {
        tx: Arc::new(Tx::new(tx)),
        ..created
    })
}
