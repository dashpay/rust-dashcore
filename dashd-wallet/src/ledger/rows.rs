//! The rows of a transaction: `txs`, `tx_values` and the next position in `meta`.

use std::collections::HashMap;

use dash_consensus::primitives::{
    BlockHash, TxHash, core_serialize, decode_tx_exact, read_compact_size, write_bytes,
    write_compact_size,
};
use dashd_wallet_api::{TxState, WalletTx};
use rusqlite::Connection;

use super::Entry;
use crate::stored::{LoadError, opt_meta, put_meta};

const NEXT_POSITION: &str = "order_pos_next";

pub(super) fn put_next_position(conn: &Connection, position: i64) -> rusqlite::Result<()> {
    put_meta(conn, NEXT_POSITION, &position.to_le_bytes())
}

pub(super) fn next_position(conn: &Connection) -> Result<i64, LoadError> {
    Ok(opt_meta(conn, NEXT_POSITION)?.map_or(0, i64::from_le_bytes))
}

/// `state`, `block`, `height` and `pos`. A transaction in the mempool is stored as an inactive one.
// Core: wallet/transaction.h:95-116
type Columns<'a> = (i64, Option<&'a [u8]>, Option<i32>, Option<u32>);

fn columns(state: &TxState) -> Columns<'_> {
    match state {
        TxState::InMempool
        | TxState::Inactive {
            abandoned: false,
        } => (0, None, None, None),
        TxState::Inactive {
            abandoned: true,
        } => (1, None, None, None),
        TxState::Confirmed {
            block,
            height,
            pos,
        } => (2, Some(block.as_bytes()), Some(*height), Some(*pos)),
        TxState::Conflicted {
            block,
            height,
        } => (3, Some(block.as_bytes()), Some(*height), None),
    }
}

fn state(
    (kind, block, height, pos): (i64, Option<Vec<u8>>, Option<i32>, Option<u32>),
) -> Option<TxState> {
    let block = block.map(|bytes| <[u8; 32]>::try_from(bytes).map(BlockHash::from)).transpose();
    match (kind, block.ok()?, height, pos) {
        (0 | 1, None, None, None) => Some(TxState::Inactive {
            abandoned: kind == 1,
        }),
        (2, Some(block), Some(height), Some(pos)) => Some(TxState::Confirmed {
            block,
            height,
            pos,
        }),
        (3, Some(block), Some(height), None) => Some(TxState::Conflicted {
            block,
            height,
        }),
        _ => None,
    }
}

/// Writes the whole entry.
pub(super) fn put(conn: &Connection, entry: &Entry) -> rusqlite::Result<()> {
    let Entry {
        tx,
        time_is_tx_time,
    } = entry;
    let txid = tx.tx.txid();
    let (state, block, height, pos) = columns(&tx.state);
    conn.prepare_cached(
        "INSERT OR REPLACE INTO txs (txid, tx, state, block, height, pos, order_pos, \
         time_received, time_smart, from_me, time_is_tx_time, order_form) \
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12)",
    )?
    .execute((
        txid.as_bytes(),
        core_serialize(tx.tx.raw()),
        state,
        block,
        height,
        pos,
        tx.order_pos,
        tx.time_received,
        tx.time_smart,
        tx.from_me,
        time_is_tx_time,
        write_form(&tx.order_form),
    ))?;
    conn.prepare_cached("DELETE FROM tx_values WHERE txid = ?1")?.execute((txid.as_bytes(),))?;
    tx.values.iter().try_for_each(|(key, value)| put_value(conn, &txid, key, value))
}

pub(super) fn put_state(conn: &Connection, txid: &TxHash, to: &TxState) -> rusqlite::Result<()> {
    let (state, block, height, pos) = columns(to);
    conn.prepare_cached(
        "UPDATE txs SET state = ?2, block = ?3, height = ?4, pos = ?5 WHERE txid = ?1",
    )?
    .execute((txid.as_bytes(), state, block, height, pos))
    .map(drop)
}

pub(super) fn delete(conn: &Connection, txid: &TxHash) -> rusqlite::Result<()> {
    conn.prepare_cached("DELETE FROM tx_values WHERE txid = ?1")?.execute((txid.as_bytes(),))?;
    conn.prepare_cached("DELETE FROM txs WHERE txid = ?1")?.execute((txid.as_bytes(),)).map(drop)
}

pub(super) fn put_value(
    conn: &Connection,
    txid: &TxHash,
    key: &str,
    value: &str,
) -> rusqlite::Result<()> {
    conn.prepare_cached("INSERT OR REPLACE INTO tx_values (txid, key, value) VALUES (?1, ?2, ?3)")?
        .execute((txid.as_bytes(), key, value))
        .map(drop)
}

pub(super) fn read(conn: &Connection) -> Result<HashMap<TxHash, Entry>, LoadError> {
    let mut entries = HashMap::new();
    let mut statement = conn.prepare(
        "SELECT txid, tx, state, block, height, pos, order_pos, time_received, time_smart, \
         from_me, time_is_tx_time, order_form FROM txs",
    )?;
    let mut rows = statement.query(())?;
    while let Some(row) = rows.next()? {
        let tx = decode_tx_exact(row.get_ref(1)?.as_blob().map_err(rusqlite::Error::from)?)
            .map_err(|_| LoadError::Corrupt)?
            .into_value();
        let txid = tx.txid();
        if row.get::<_, Vec<u8>>(0)? != txid.as_bytes() {
            return Err(LoadError::Corrupt);
        }
        let state = state((row.get(2)?, row.get(3)?, row.get(4)?, row.get(5)?));
        let form = row.get_ref(11)?.as_blob().map_err(rusqlite::Error::from)?;
        let entry = Entry {
            tx: WalletTx {
                tx: tx.into(),
                state: state.ok_or(LoadError::Corrupt)?,
                order_pos: row.get(6)?,
                time_received: row.get(7)?,
                time_smart: row.get(8)?,
                from_me: row.get(9)?,
                values: Default::default(),
                order_form: read_form(form).ok_or(LoadError::Corrupt)?,
            },
            time_is_tx_time: row.get(10)?,
        };
        entries.insert(txid, entry);
    }
    let mut statement = conn.prepare("SELECT txid, key, value FROM tx_values")?;
    let mut rows = statement.query(())?;
    while let Some(row) = rows.next()? {
        let txid: [u8; 32] = row.get(0)?;
        let entry = entries.get_mut(&TxHash::from(txid)).ok_or(LoadError::Corrupt)?;
        entry.tx.values.insert(row.get(1)?, row.get(2)?);
    }
    Ok(entries)
}

/// Core's serialization of `vOrderForm`.
fn write_form(form: &[(String, String)]) -> Vec<u8> {
    let mut bytes = Vec::new();
    write_compact_size(form.len() as u64, &mut bytes);
    for (key, value) in form {
        write_bytes(key.as_bytes(), &mut bytes);
        write_bytes(value.as_bytes(), &mut bytes);
    }
    bytes
}

fn read_form(mut bytes: &[u8]) -> Option<Vec<(String, String)>> {
    let count = read_compact_size(&mut bytes, false).ok()?;
    let mut text = || {
        let len = usize::try_from(read_compact_size(&mut bytes, false).ok()?).ok()?;
        let (text, rest) = bytes.split_at_checked(len)?;
        bytes = rest;
        String::from_utf8(text.to_vec()).ok()
    };
    let form = (0..count).map(|_| Some((text()?, text()?))).collect::<Option<_>>()?;
    bytes.is_empty().then_some(form)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_order_form_is_read_as_it_was_written() {
        // The last is over the limit that Core's streams have.
        let (long, huge) = ("x".repeat(300), "y".repeat((32 << 20) + 1));
        for form in [vec![], vec![("n", "0"), ("", ""), ("Message", &*long)], vec![("", &*huge)]] {
            let form: Vec<_> =
                form.iter().map(|(key, value)| (key.to_string(), value.to_string())).collect();
            let bytes = write_form(&form);
            assert_eq!(read_form(&bytes), Some(form));
            assert_eq!(read_form(&bytes[..bytes.len() - 1]), None);
            assert_eq!(read_form(&[&bytes[..], &[0]].concat()), None);
        }
        assert_eq!(read_form(&[253, 255, 255]), None);
        assert_eq!(read_form(&[[255; 9], [255; 9]].concat()), None);
        assert_eq!(read_form(&[1, 1, 0xff, 0]), None);
    }
}
