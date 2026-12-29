//! The transactions of a wallet that is imported whole.

use std::collections::HashSet;

use dash_consensus::MAX_MONEY;
use dash_consensus::primitives::decode_tx_exact;
use dashd_wallet_api::{Amount, StoredTxState, TxImport, TxState, WalletTx};
use rusqlite::Connection;

use super::{Entry, NO_HEIGHT, rows};
use crate::import::repeated;

/// `nOrderPos` of a transaction without a position.
const NONE: i64 = -1;

/// No wallet comes near it, and the positions that follow stay in range.
const MAX_POSITION: i64 = 1 << 62;

pub(crate) struct PlannedTxs {
    entries: Vec<Entry>,
    next_position: i64,
}

impl PlannedTxs {
    pub fn new(txs: Vec<TxImport>, next_position: i64) -> Result<PlannedTxs, String> {
        let is_position = |position: &i64| (0..MAX_POSITION).contains(position);
        if !is_position(&next_position) {
            return Err("The next order position is out of range".into());
        }
        let mut ids = HashSet::new();
        let mut total: Amount = 0;
        let mut entries = Vec::with_capacity(txs.len());
        for import in txs {
            let tx = decode_tx_exact(&import.bytes);
            let tx = tx.map_err(|e| format!("A transaction cannot be read: {e}"))?.into_value();
            if !ids.insert(tx.txid()) {
                return Err(repeated("transaction"));
            }
            for output in tx.raw().outputs().iter() {
                if !(0..=MAX_MONEY).contains(&output.value()) {
                    return Err("A transaction's output is out of range".into());
                }
                // The sums of a balance must not overflow.
                total = total
                    .checked_add(output.value())
                    .ok_or("The outputs of all transactions together are out of range")?;
            }
            // Two can have the same one: Core's own `ReorderTransactions` can give it.
            if import.order_pos.is_some_and(|position| !is_position(&position)) {
                return Err("An order position is out of range".into());
            }
            entries.push(Entry {
                tx: WalletTx {
                    tx: tx.into(),
                    state: state(import.state),
                    order_pos: import.order_pos.unwrap_or(NONE),
                    time_received: import.time_received,
                    time_smart: import.time_smart,
                    from_me: import.from_me,
                    values: import.values,
                    order_form: import.order_form,
                },
                time_is_tx_time: false,
            });
        }
        if entries.iter().any(|entry| entry.tx.order_pos == NONE) {
            reorder(&mut entries);
        }
        let last = entries.iter().map(|entry| entry.tx.order_pos).max();
        Ok(PlannedTxs {
            next_position: next_position.max(last.map_or(0, |last| last + 1)),
            entries,
        })
    }

    pub fn len(&self) -> usize {
        self.entries.len()
    }

    pub fn write(&self, conn: &Connection) -> rusqlite::Result<()> {
        rows::put_next_position(conn, self.next_position)?;
        self.entries.iter().try_for_each(|entry| rows::put(conn, entry))
    }
}

fn state(stored: StoredTxState) -> TxState {
    match stored {
        StoredTxState::Confirmed {
            block,
            pos,
        } => TxState::Confirmed {
            block,
            height: NO_HEIGHT,
            pos,
        },
        StoredTxState::Conflicted {
            block,
        } => TxState::Conflicted {
            block,
            height: NO_HEIGHT,
        },
        StoredTxState::Inactive {
            abandoned,
        } => TxState::Inactive {
            abandoned,
        },
    }
}

/// `ReorderTransactions`: gives a position to those without one, by the time they were received.
// Core: wallet/wallet.cpp:964
fn reorder(entries: &mut [Entry]) {
    entries.sort_by_key(|entry| entry.tx.time_received);
    let mut next = 0;
    // Ascending.
    let mut given = Vec::new();
    for entry in entries {
        let position = &mut entry.tx.order_pos;
        if *position == NONE {
            given.push(next);
            *position = next;
        } else {
            *position += given.partition_point(|start| start <= position) as i64;
        }
        next = next.max(*position + 1);
    }
}
