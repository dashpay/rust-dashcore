//! What [`WalletLoader::export`](dashd_wallet_api::WalletLoader::export) gives: the plan that
//! describes a wallet, from which [`import`](crate::import) makes the same one.

use std::collections::HashSet;

use dash_consensus::primitives::{BlockHash, core_serialize};
use dash_signing::key_io::hash160;
use dashd_lockedpool::Secure;
use dashd_wallet_api::{
    Birth, DescriptorImport, ExtTable, HdSecrets, KeyUse, PhraseImport, RootImport, SeedImport,
    StoredTxState, TxImport, TxState, WalletChain, WalletError, WalletImport, WalletTx,
};

use crate::Result;
use crate::keys::Keystore;
use crate::state::WalletState;
use crate::stored::kind_of;

fn corrupted() -> WalletError {
    WalletError::Wallet("Wallet corrupted".into())
}

/// The plan of `state`, whose secret keys have to be open. `chain` is the node's.
pub(crate) fn export(state: &WalletState, chain: &dyn WalletChain) -> Result<WalletImport> {
    state.check()?;
    let keys = state.keys();
    if keys.has_any() {
        keys.require(KeyUse::Export)?;
    }
    // A load that has a best block passes over the birth time.
    let best_block = match state.scan_owed() {
        Some(_) => Vec::new(),
        None => state.locator().to_vec(),
    };
    let mut plan = WalletImport {
        kind: kind_of(state.flags()),
        flags: state.flags(),
        version: state.version,
        birth_time: match best_block.is_empty() {
            true => scan_from(state, chain),
            false => state.first_key_time(),
        },
        seed: seed(state)?,
        hd_counters: Vec::new(),
        hd_key_times: Vec::new(),
        key_pool: Vec::new(),
        keys: Vec::new(),
        watch: Vec::new(),
        descriptors: descriptors(state),
        txs: state.ledger().ordered().map(|entry| tx(&entry.tx)).collect(),
        address_book: state.address_book().values().cloned().collect(),
        dest_data: Vec::new(),
        locked_coins: state.coins().stored_locks().copied().collect(),
        ext: ext_rows(state)?,
        order_pos_next: state.ledger().next_position(),
        best_block,
        encrypt_with: None,
    };
    for (script, records) in state.all_dest_data() {
        let records =
            records.iter().map(|(key, value)| (script.clone(), key.clone(), value.clone()));
        plan.dest_data.extend(records);
    }
    if let Some(legacy) = state.legacy() {
        legacy.export(keys, &mut plan).ok_or_else(corrupted)?;
    }
    Ok(plan)
}

/// Where a load without a best block has to start: such a load forgets the block of each
/// transaction until its scan comes to it.
fn scan_from(state: &WalletState, chain: &dyn WalletChain) -> Option<i64> {
    let mut blocks: HashSet<BlockHash> = state
        .ledger()
        .unordered()
        .filter_map(|entry| match entry.tx.state {
            TxState::Confirmed {
                block,
                ..
            }
            | TxState::Conflicted {
                block,
                ..
            } => Some(block),
            _ => None,
        })
        .collect();
    if chain.tip().is_none() && !(blocks.is_empty() && state.locator().is_empty()) {
        // Nobody knows the times of the blocks.
        return Some(1);
    }
    if !state.locator().is_empty() {
        let fork = chain.find_locator_fork(state.locator());
        blocks.extend(fork.and_then(|height| chain.block_hash(height)));
    }
    let times = blocks.iter().filter_map(|block| Some(chain.find_block(block)?.time));
    times.chain(state.scan_owed()).chain(state.first_key_time()).min()
}

fn seed(state: &WalletState) -> Result<Option<SeedImport>> {
    let keys = state.keys();
    if keys.master().is_none() {
        return Ok(None);
    }
    let secrets = state.sql(|conn| keys.hd_secrets(conn, KeyUse::Export))?;
    seed_of(keys, secrets)
}

/// The seed of `keys`, whose master key came from `secrets`.
pub(crate) fn seed_of(keys: &Keystore, secrets: Option<HdSecrets>) -> Result<Option<SeedImport>> {
    let Some(master) = keys.master() else {
        return Ok(None);
    };
    let (seed, phrase) = match secrets {
        Some(HdSecrets {
            seed,
            mnemonic,
            passphrase,
        }) => {
            let has_phrase = !(mnemonic.as_bytes().is_empty() && passphrase.as_bytes().is_empty());
            let phrase = has_phrase.then_some(PhraseImport {
                mnemonic,
                passphrase,
            });
            (Some(seed).filter(|seed| !seed.as_bytes().is_empty()), phrase)
        }
        None => (None, None),
    };
    let root = match seed {
        Some(seed) => RootImport::Seed(seed),
        None => {
            let id = hash160(&master.pubkey.serialize());
            let key = keys.master_key(&id, KeyUse::Export).ok_or_else(corrupted)?;
            RootImport::MasterKey {
                secret: Secure::from_slice(key.secret.bytes()),
                chain_code: Secure::from_slice(&master.encode()[9..41]),
            }
        }
    };
    Ok(Some(SeedImport {
        root,
        phrase,
    }))
}

fn descriptors(state: &WalletState) -> Vec<(DescriptorImport, bool)> {
    let sources = state.registry().sources();
    sources
        .map(|source| {
            let descriptor = &source.descriptor;
            let find = state.keys().of_source(source, KeyUse::Export);
            let mut text = descriptor.with_known_secrets(&find, &state.params.io);
            let import = DescriptorImport {
                descriptor: std::mem::take(&mut *text),
                active: source.active.is_some(),
                internal: source.active.unwrap_or(false),
                range: descriptor.range(),
                next_index: descriptor.next_index(),
                timestamp: Birth::Time(descriptor.position().created),
                label: None,
            };
            (import, source.own.is_some())
        })
        .collect()
}

fn tx(tx: &WalletTx) -> TxImport {
    TxImport {
        bytes: core_serialize(tx.tx.raw()),
        state: match tx.state {
            TxState::Confirmed {
                block,
                pos,
                ..
            } => StoredTxState::Confirmed {
                block,
                pos,
            },
            TxState::Conflicted {
                block,
                ..
            } => StoredTxState::Conflicted {
                block,
            },
            TxState::InMempool => StoredTxState::Inactive {
                abandoned: false,
            },
            TxState::Inactive {
                abandoned,
            } => StoredTxState::Inactive {
                abandoned,
            },
        },
        order_pos: Some(tx.order_pos),
        time_received: tx.time_received,
        time_smart: tx.time_smart,
        from_me: tx.from_me,
        values: tx.values.clone(),
        order_form: tx.order_form.clone(),
    }
}

type ExtRow = (ExtTable, Vec<u8>, Vec<u8>);

/// The rows of every table, the CoinJoin salt too.
fn ext_rows(state: &WalletState) -> Result<Vec<ExtRow>> {
    state.sql(|conn| {
        let mut statement =
            conn.prepare("SELECT key, value FROM ext_kv WHERE owner = ?1 ORDER BY key")?;
        let mut all = Vec::new();
        for table in ExtTable::KNOWN {
            let rows = statement
                .query_map((table,), |row| Ok((ExtTable(table), row.get(0)?, row.get(1)?)))?;
            for row in rows {
                all.push(row?);
            }
        }
        Ok(all)
    })
}
