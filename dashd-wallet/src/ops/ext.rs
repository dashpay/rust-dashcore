use dashd_wallet_api::{ExtStore, ExtTable};
use rusqlite::OptionalExtension as _;

use crate::Result;
use crate::ops::Ops;
use crate::stored::put_ext;

impl ExtStore for Ops<'_> {
    fn ext_get(&self, table: ExtTable, key: &[u8]) -> Result<Option<Vec<u8>>> {
        let table = table.known()?;
        self.state.sql(|conn| {
            conn.prepare_cached("SELECT value FROM ext_kv WHERE owner = ?1 AND key = ?2")?
                .query_row((table, key), |row| row.get(0))
                .optional()
        })
    }

    fn ext_put(&mut self, table: ExtTable, key: &[u8], value: &[u8]) -> Result<()> {
        let table = table.writable()?;
        self.state.write(|state| state.change(|conn| put_ext(conn, table, key, value)))
    }

    fn ext_delete(&mut self, table: ExtTable, key: &[u8]) -> Result<bool> {
        let table = table.writable()?;
        self.state.write(|state| {
            state.change(|conn| {
                let deleted = conn
                    .prepare_cached("DELETE FROM ext_kv WHERE owner = ?1 AND key = ?2")?
                    .execute((table, key))?;
                Ok(deleted > 0)
            })
        })
    }

    fn ext_scan(
        &self,
        table: ExtTable,
        prefix: &[u8],
        f: &mut dyn FnMut(&[u8], &[u8]) -> bool,
    ) -> Result<()> {
        let table = table.known()?;
        self.state.sql(|conn| {
            let mut statement = conn.prepare_cached(
                "SELECT key, value FROM ext_kv WHERE owner = ?1 AND key >= ?2 ORDER BY key",
            )?;
            let mut rows = statement.query((table, prefix))?;
            while let Some(row) = rows.next()? {
                let key = row.get_ref(0)?.as_blob()?;
                if !key.starts_with(prefix) || !f(key, row.get_ref(1)?.as_blob()?) {
                    break;
                }
            }
            Ok(())
        })
    }
}
