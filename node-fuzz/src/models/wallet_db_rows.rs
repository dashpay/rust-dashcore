//! `wallet_db_rows` (WL2a-11): the file of a node wallet with damaged rows. No oracle: the wallet
//! loads or says why not, and one that loads answers and loads again. `dashd_wallet::damage` has
//! the input's form.

use dashd_wallet::damage;
use node_l1::Divergence;

pub(super) fn check(data: &[u8]) -> Result<(), Divergence> {
    match damage::check(data) {
        Ok(_) => Ok(()),
        Err(broken) => {
            eprintln!("wallet_db_rows: {}: {}", broken.what, broken.error);
            Err(Divergence {
                field: broken.what,
            })
        }
    }
}

#[cfg(test)]
mod tests {
    use std::path::PathBuf;

    use super::*;

    #[test]
    fn seeds_hold() {
        let dir: PathBuf = [env!("CARGO_MANIFEST_DIR"), "seeds", "wallet_db_rows"].iter().collect();
        for entry in std::fs::read_dir(dir).unwrap() {
            let path = entry.unwrap().path();
            assert!(check(&std::fs::read(&path).unwrap()).is_ok(), "{}", path.display());
        }
    }
}
