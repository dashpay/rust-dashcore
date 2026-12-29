// SPDX-License-Identifier: MIT

//! Blocks with spending transactions and their undo data, for the data object and host tests.

use std::sync::Arc;

use dash_consensus::coins::{BlockUndo, Coin, TxUndo};
use dash_consensus::{Block, Header, Tx, TxRef};
use dash_primitives::{BlockHeader, OutPoint, Transaction, TxHash, TxIn, TxOut, TxType};

use crate::SpentIndexKey;

pub const P2PKH: [u8; 25] = [
    0x76, 0xa9, 0x14, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 0x88,
    0xac,
];
pub const P2SH: [u8; 23] = [
    0xa9, 0x14, 21, 22, 23, 24, 25, 26, 27, 28, 29, 30, 31, 32, 33, 34, 35, 36, 37, 38, 39, 40,
    0x87,
];

fn tx(inputs: Vec<TxIn>, tag: u32) -> TxRef {
    let out = TxOut::from_duffs(i64::from(tag), vec![0x51].into());
    Arc::new(Tx::new(Transaction::new(1, TxType::new(0), inputs, vec![out], tag, vec![])))
}

/// A coinbase whose lock time is `tag`, so each tag has its own txid.
pub fn coinbase(tag: u32) -> TxRef {
    let input = TxIn::new(OutPoint::new(TxHash::from([0; 32]), u32::MAX), vec![0x51].into(), 0);
    tx(vec![input], tag)
}

/// A transaction spending `prevouts`, its txid set by `tag`.
pub fn spend(prevouts: &[SpentIndexKey], tag: u32) -> TxRef {
    let inputs = prevouts
        .iter()
        .map(|k| TxIn::new(OutPoint::new(k.txid, k.index), Default::default(), u32::MAX))
        .collect();
    tx(inputs, tag)
}

pub fn block(txs: Vec<TxRef>) -> Block {
    Block::new(Header::new(BlockHeader::default()), txs)
}

/// Core's serialised `CBlockUndo` of `txs`, one list of spent coins per transaction.
pub fn undo(txs: Vec<Vec<Coin>>) -> Vec<u8> {
    let undo = BlockUndo {
        txs: txs
            .into_iter()
            .map(|coins| TxUndo {
                coins,
            })
            .collect(),
    };
    undo.core_bytes().as_slice().to_vec()
}
