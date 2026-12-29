//! The size a transaction will have with its signatures.

use bitcoin_hashes::hash160;
use dash_consensus::primitives::{OutPoint, Transaction, compact_size_len};
use dash_consensus::{CoreSerialize as _, TxRef};
use dash_signing::sign::ScriptId;
use dashd_wallet_api::{CoinControl, Script, SolvingData, WalletOps};

use crate::coins::size::input_size;
pub(crate) use crate::coins::size::max_signed_input_size;

/// Hash160: the id of a script or a public key.
pub(super) fn script_id(bytes: &[u8]) -> ScriptId {
    hash160::Hash::hash(bytes).to_byte_array()
}

/// [`max_signed_input_size`] by what the wallet knows, then by what the caller brought.
pub(super) fn input_size_of(
    ops: &dyn WalletOps,
    outpoint: &OutPoint,
    script: &[u8],
    control: Option<&CoinControl>,
) -> Option<usize> {
    let max_sig = control.is_some_and(|control| {
        control.allow_watch_only || control.external_txouts.contains_key(outpoint)
    });
    let of = |solving: &SolvingData| max_signed_input_size(script, solving, max_sig);
    ops.solving_data(script)
        .and_then(|solving| of(&solving))
        .or_else(|| of(&control?.external_provider))
}

/// `FillInputToWeight`: the size of an input padded to `weight`, up to 2 bytes less where no
/// script length gives it. `None` below the size of an empty input.
// Core: wallet/wallet.cpp:1875
fn padded_input_size(weight: i64) -> Option<usize> {
    let add = usize::try_from(weight).ok()?.checked_sub(input_size(0))?;
    if add == 0 {
        return Some(input_size(0));
    }
    Some(input_size(add - (compact_size_len(add as u64) - 1)))
}

/// `CalculateMaximumSignedTxSize`: `None` when an input's coin is unknown or cannot be solved.
// Core: wallet/spend.cpp:54-88, wallet/wallet.cpp:1909 DummySignTx
pub fn max_signed_size(
    ops: &dyn WalletOps,
    tx: &Transaction,
    control: Option<&CoinControl>,
) -> Option<usize> {
    let coins: Vec<(OutPoint, Script)> = tx
        .inputs()
        .iter()
        .map(|input| coin(ops, input.prevout(), control))
        .collect::<Option<_>>()?;
    let unsigned: usize =
        tx.inputs().iter().map(|input| input_size(input.script_sig().len())).sum();
    let mut size = tx.core_size() - unsigned;
    for (outpoint, script) in &coins {
        let weight = control.and_then(|control| control.input_weights.get(outpoint));
        size += match weight {
            Some(weight) => padded_input_size(*weight)?,
            None => input_size_of(ops, outpoint, script, control)?,
        };
    }
    Some(size)
}

fn coin(
    ops: &dyn WalletOps,
    outpoint: OutPoint,
    control: Option<&CoinControl>,
) -> Option<(OutPoint, Script)> {
    let script = match ops.tx(&outpoint.txid()) {
        Some(tx) => output_script(&tx.tx, outpoint.index())?,
        None => control?.external_txouts.get(&outpoint)?.script_pubkey().as_bytes().to_vec(),
    };
    Some((outpoint, script))
}

fn output_script(tx: &TxRef, index: u32) -> Option<Script> {
    let out = tx.raw().outputs().get(usize::try_from(index).ok()?)?;
    Some(out.script_pubkey().as_bytes().to_vec())
}

#[cfg(test)]
mod tests {
    use super::*;

    // Core: wallet/test/spend_tests.cpp:64-114
    #[test]
    fn an_input_is_padded_to_its_weight() {
        assert_eq!([-1, 0, 40].map(padded_input_size), [None; 3]);
        // What the weight adds to an empty input, and the script length that gives it.
        for (added, script_sig) in [
            (0, 0),
            (1, 1),
            (252, 252),
            (253, 251),
            (262, 260),
            (263, 261),
            (65535, 65533),
            (65536, 65532),
            (65545, 65541),
            (65546, 65542),
        ] {
            assert_eq!(padded_input_size(41 + added), Some(input_size(script_sig)), "{added}");
        }
    }
}
