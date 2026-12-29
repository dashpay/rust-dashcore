//! What the wallets know of the coins that a transaction spends, for `sendrawtransaction`: the
//! light client has no coins to check it against.

use std::collections::HashMap;

use dash_consensus::Tx;
use dashd_wallet_api::{TxState, WalletChain, WalletError, WalletLoader, with_ops};

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OwnedCoin {
    pub value: i64,
    pub script_pubkey: Vec<u8>,
    /// How deep a coinbase's coin is for a spend in the next block.
    pub coinbase_depth: Option<i64>,
}

/// What a wallet knows of an input. The later one wins.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum InputCoin {
    Unspent(OwnedCoin),
    SpentInMempool(OwnedCoin),
    SpentByInstantSend,
    SpentInBlock,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OwnedInputScan {
    /// A wallet has the transaction itself, in the mempool or in a block.
    pub known_txid: bool,
    pub known_in_block: bool,
    pub inputs: Vec<Option<InputCoin>>,
}

fn is_live(state: &TxState) -> bool {
    matches!(state, TxState::Confirmed { .. } | TxState::InMempool)
}

fn coinbase_depth(tx: &Tx, state: &TxState, tip: Option<i32>) -> Option<i64> {
    match state {
        TxState::Confirmed {
            height,
            ..
        } if tx.is_coinbase() => Some(i64::from(tip?) + 1 - i64::from(*height)),
        _ => None,
    }
}

/// Looks `tx` and its inputs up in every loaded wallet.
pub fn collect_owned_inputs(
    loader: &dyn WalletLoader,
    chain: &dyn WalletChain,
    tx: &Tx,
) -> Result<OwnedInputScan, WalletError> {
    let mut scan = OwnedInputScan {
        known_txid: false,
        known_in_block: false,
        inputs: vec![None; tx.inputs().len()],
    };
    let txid = tx.txid();
    let tip = chain.tip().map(|tip| tip.height);
    let index: HashMap<_, _> =
        tx.inputs().iter().enumerate().map(|(i, input)| (input.prevout(), i)).collect();
    for wallet in loader.wallets() {
        with_ops(&*wallet, |ops| {
            if let Some(own) = ops.tx(&txid).filter(|own| is_live(&own.state)) {
                scan.known_txid = true;
                scan.known_in_block |= matches!(own.state, TxState::Confirmed { .. });
            }
            for (outpoint, i) in &index {
                let from = ops.tx(&outpoint.txid()).filter(|from| is_live(&from.state));
                let Some(from) = from else {
                    continue;
                };
                let output = from.tx.outputs().get(outpoint.index() as usize);
                if let Some(output) = output
                    && !ops.is_mine(output.script_pubkey().as_bytes()).is_empty()
                    && scan.inputs[*i].is_none()
                {
                    scan.inputs[*i] = Some(InputCoin::Unspent(OwnedCoin {
                        value: output.value(),
                        script_pubkey: output.script_pubkey().as_bytes().to_vec(),
                        coinbase_depth: coinbase_depth(&from.tx, &from.state, tip),
                    }));
                }
            }
            Ok(())
        })?;
    }
    // One wallet may have the coin and another one its spender.
    for wallet in loader.wallets() {
        with_ops(&*wallet, |ops| {
            ops.txs_unordered(&mut |other| {
                let spender = other.tx.txid();
                if spender == txid || !is_live(&other.state) {
                    return true;
                }
                for input in other.tx.inputs() {
                    let Some(slot) = index.get(&input.prevout()).map(|i| &mut scan.inputs[*i])
                    else {
                        continue;
                    };
                    let spent = match (&other.state, slot.take()) {
                        (
                            TxState::Confirmed {
                                ..
                            },
                            _,
                        )
                        | (_, Some(InputCoin::SpentInBlock)) => Some(InputCoin::SpentInBlock),
                        _ if chain.is_instant_send_locked(&spender) => {
                            Some(InputCoin::SpentByInstantSend)
                        }
                        (_, Some(InputCoin::Unspent(coin))) => {
                            Some(InputCoin::SpentInMempool(coin))
                        }
                        (_, before) => before,
                    };
                    *slot = spent;
                }
                true
            });
            Ok(())
        })?;
    }
    Ok(scan)
}
