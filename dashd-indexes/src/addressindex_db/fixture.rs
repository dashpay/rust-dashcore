// SPDX-License-Identifier: MIT

//! Transactions paying addresses, for the data object and host tests.

use std::sync::Arc;

use dash_consensus::{Tx, TxRef};
use dash_primitives::{OutPoint, Transaction, TxHash, TxIn, TxOut, TxType};

use crate::Txid;

pub fn p2pkh(b: u8) -> Vec<u8> {
    [&[0x76, 0xa9, 0x14][..], &[b; 20], &[0x88, 0xac]].concat()
}

pub fn p2sh(b: u8) -> Vec<u8> {
    [&[0xa9, 0x14][..], &[b; 20], &[0x87]].concat()
}

/// A transaction spending `prevouts` and paying `outputs`, its txid set by `tag`; with no
/// prevouts, a coinbase.
pub fn tx(prevouts: &[(Txid, u32)], outputs: &[(i64, &[u8])], tag: u32) -> TxRef {
    let inputs = if prevouts.is_empty() {
        let null = OutPoint::new(TxHash::from([0; 32]), u32::MAX);
        vec![TxIn::new(null, vec![0x51].into(), 0)]
    } else {
        prevouts
            .iter()
            .map(|&(txid, index)| TxIn::new(OutPoint::new(txid, index), Default::default(), 0))
            .collect()
    };
    let outputs = outputs.iter().map(|&(v, s)| TxOut::from_duffs(v, s.to_vec().into())).collect();
    Arc::new(Tx::new(Transaction::new(1, TxType::new(0), inputs, outputs, tag, vec![])))
}
