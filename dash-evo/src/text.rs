//! `ToString()` of transactions and their outputs, as Core's log lines and errors print them.

use dash_consensus::Tx;
use dash_consensus::primitives::TxOut;
use dash_consensus::subsidy::COIN;
use dash_types::Numeric;

/// `CTransaction::ToString()`.
// Core: v24.0.2 src/primitives/transaction.cpp:45-69, :147-163
pub fn tx_to_string(tx: &Tx) -> String {
    tx_string("CTransaction", tx)
}

/// `CMutableTransaction::ToString()`: [`tx_to_string`] under the mutable type's name.
// Core: v24.0.2 src/primitives/transaction.cpp:97-113
pub fn mutable_tx_to_string(tx: &Tx) -> String {
    tx_string("CMutableTransaction", tx)
}

fn tx_string(name: &str, tx: &Tx) -> String {
    let raw = tx.raw();
    let txid = tx.txid().to_string();
    let mut s = format!(
        "{name}(hash={}, ver={}, type={}, vin.size={}, vout.size={}, nLockTime={}, vExtraPayload.size={})\n",
        &txid[..10],
        raw.version(),
        raw.tx_type().to_base(),
        raw.inputs().len(),
        raw.outputs().len(),
        raw.lock_time(),
        raw.extra_payload().len()
    );
    for input in raw.inputs() {
        let script = hex_str(input.script_sig().as_bytes());
        s.push_str("    CTxIn(");
        let prevout = input.prevout();
        s.push_str(&format!("COutPoint({}, {})", prevout.txid(), prevout.index()));
        if prevout.is_null() {
            s.push_str(&format!(", coinbase {script}"));
        } else {
            s.push_str(&format!(", scriptSig={}", &script[..script.len().min(24)]));
        }
        if input.sequence() != u32::MAX {
            s.push_str(&format!(", nSequence={}", input.sequence()));
        }
        s.push_str(")\n");
    }
    for output in raw.outputs() {
        s.push_str("    ");
        s.push_str(&txout_to_string(output));
        s.push('\n');
    }
    s
}

/// `CTxOut::ToString()`.
// Core: v24.0.2 src/primitives/transaction.cpp:66-69
pub fn txout_to_string(output: &TxOut) -> String {
    let value = output.value();
    let script = hex_str(output.script_pubkey().as_bytes());
    format!(
        "CTxOut(nValue={}.{:08}, scriptPubKey={})",
        value / COIN,
        value % COIN,
        &script[..script.len().min(30)]
    )
}

fn hex_str(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

#[cfg(test)]
mod tests {
    use dash_consensus::primitives::{OutPoint, Transaction, TxHash, TxIn, TxType};

    use super::*;

    /// Core's formats, inputs and outputs included: a null prevout prints the whole scriptSig as
    /// `coinbase`, any other the first 12 bytes and a non-final `nSequence`; an output's script is
    /// cut at 15 bytes.
    // Core: v24.0.2 src/primitives/transaction.cpp:21-24, :45-69, :97-113, :147-163
    #[test]
    fn transactions_print_as_core_does() {
        let tx = Tx::new(Transaction::new(
            3,
            TxType::CoinbaseCommitment,
            vec![
                TxIn::new(
                    OutPoint::new(TxHash::from([0; 32]), u32::MAX),
                    vec![0x6a].into(),
                    u32::MAX,
                ),
                TxIn::new(OutPoint::new(TxHash::from([0x11; 32]), 1), vec![0xab; 20].into(), 5),
            ],
            vec![
                TxOut::from_duffs(150_000_000, vec![0xcd; 20].into()),
                TxOut::from_duffs(11, vec![0x52].into()),
            ],
            7,
            vec![1, 2],
        ));
        let hash = &tx.txid().to_string()[..10];
        let body = format!(
            "(hash={hash}, ver=3, type=5, vin.size=2, vout.size=2, nLockTime=7, vExtraPayload.size=2)\n\
             \x20   CTxIn(COutPoint({}, 4294967295), coinbase 6a)\n\
             \x20   CTxIn(COutPoint({}, 1), scriptSig={}, nSequence=5)\n\
             \x20   CTxOut(nValue=1.50000000, scriptPubKey={})\n\
             \x20   CTxOut(nValue=0.00000011, scriptPubKey=52)\n",
            "0".repeat(64),
            "1".repeat(64),
            "ab".repeat(12),
            "cd".repeat(15)
        );
        assert_eq!(mutable_tx_to_string(&tx), format!("CMutableTransaction{body}"));
        assert_eq!(tx_to_string(&tx), format!("CTransaction{body}"));
        assert_eq!(
            txout_to_string(&TxOut::from_duffs(-150_000_001, vec![0x52].into())),
            "CTxOut(nValue=-1.-50000001, scriptPubKey=52)"
        );
    }
}
