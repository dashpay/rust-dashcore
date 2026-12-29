use crate::error::WalletError;

/// Key-value tables for the wallet's other owners (CoinJoin, governance, the importers).
pub trait ExtStore {
    fn ext_get(&self, table: ExtTable, key: &[u8]) -> Result<Option<Vec<u8>>, WalletError>;

    /// Refuses the table [`READ_ONLY`](ExtTable::READ_ONLY), as `ext_delete` does.
    fn ext_put(&mut self, table: ExtTable, key: &[u8], value: &[u8]) -> Result<(), WalletError>;

    /// False when there was no such key.
    fn ext_delete(&mut self, table: ExtTable, key: &[u8]) -> Result<bool, WalletError>;

    /// Keys and values under `prefix`, ascending, until `f` returns false.
    fn ext_scan(
        &self,
        table: ExtTable,
        prefix: &[u8],
        f: &mut dyn FnMut(&[u8], &[u8]) -> bool,
    ) -> Result<(), WalletError>;
}

/// A table by name; one that is not [`KNOWN`](Self::KNOWN) is an error.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct ExtTable(pub &'static str);

impl ExtTable {
    pub const KNOWN: [&'static str; 5] =
        ["cj_salt", "cj_pending_obs", "gov_objects", "platform_data", "imp_report"];

    /// The salt has `CoinJoinOps::set_coinjoin_salt`.
    pub const READ_ONLY: &'static str = "cj_salt";

    /// The table's name if it can be written here.
    pub fn writable(self) -> Result<&'static str, WalletError> {
        let name = self.known()?;
        if name == Self::READ_ONLY {
            return Err(WalletError::Misc(format!("the wallet table {name} is not to be written")));
        }
        Ok(name)
    }

    /// The table's name if there is one.
    pub fn known(self) -> Result<&'static str, WalletError> {
        let known = Self::KNOWN.into_iter().find(|known| *known == self.0);
        known.ok_or_else(|| WalletError::Misc(format!("no wallet table {}", self.0)))
    }
}
