//! `importdescriptors`.

use dash_signing::key_io::extract_destination;
use dashd_wallet_api::{
    AddressPurpose, Birth, DescriptorImport, ImportOutcome, WalletChain, WalletError, WalletKind,
};

use crate::Result;
use crate::spk::descriptor::{Import, ImportError, TopUpError, WalletDescriptor};
use crate::state::WalletState;
use crate::stored::kind_of;

impl WalletState {
    /// `AddWalletDescriptor`, on a descriptor the wallet may have, and what the command does after
    /// it: the descriptor becomes the active one of its kind, or no longer is.
    // Core: wallet/wallet.cpp:4610-4675, wallet/rpc/backup.cpp:1783-1812
    pub fn import_descriptor(&mut self, import: &DescriptorImport) -> Result<ImportOutcome> {
        if kind_of(self.flags()) != WalletKind::Descriptor {
            return Err(could_not_add());
        }
        let created = self.birth_time(import.timestamp);
        let Import {
            descriptor,
            position,
            keys,
        } = WalletDescriptor::import(import, created, &self.params.io).map_err(refused)?;
        if self.keys().is_watch_only() && !keys.is_empty() {
            return Err(WalletError::Wallet(
                "Cannot import private keys to a wallet with private keys disabled".into(),
            ));
        }
        let id = *descriptor.id();
        let (ranged, has_type) = (descriptor.is_range(), descriptor.has_output_type());
        let size = self.params.keypool.max(1);
        self.write(|state| {
            if state.registry().get(&id).is_none() {
                state.add_descriptor(descriptor)?;
            }
            for (key_id, key) in keys {
                let source = state.registry().get(&id).expect("it is there now");
                if !state.keys().has_key(source, &key_id) {
                    state.add_descriptor_key(id, key_id, key)?;
                }
            }
            let added = state
                .change_descriptor(&id, |descriptor, find| {
                    let change = descriptor.take_import(&id, position, size, find)?;
                    let scripts = change.entries.iter().flat_map(|entry| &entry.scripts);
                    Ok((scripts.cloned().collect::<Vec<_>>(), change))
                })?
                .map_err(refused)?;
            if !ranged && !import.internal {
                let label = import.label.as_deref().unwrap_or_default();
                let source = &state.registry().get(&id).expect("it is there now").descriptor;
                let scripts = source.entries(0..1).ok_or_else(could_not_add)?;
                for script in scripts.iter().flat_map(|entry| &entry.scripts) {
                    if let Some(address) = extract_destination(script) {
                        let purpose = Some(AddressPurpose::Receive);
                        state.set_label(&address.script(), label, purpose)?;
                    }
                }
            }
            if !added.is_empty() {
                state.note_import();
            }
            // The command refuses an active one without a range or with several types.
            if has_type {
                state.set_active(&id, import.internal, import.active)?;
            }
            Ok(match added.is_empty() {
                true => ImportOutcome::AlreadyPresent,
                false => ImportOutcome::Added(added),
            })
        })
    }

    pub fn birth_time(&self, birth: Birth) -> i64 {
        birth_time(self.chain(), birth)
    }
}

pub(crate) fn birth_time(chain: &dyn WalletChain, birth: Birth) -> i64 {
    match birth {
        // Core: wallet/rpc/backup.cpp:1898, `minimum_timestamp`, and :1912
        Birth::Genesis => 1,
        Birth::Time(time) => time.max(1),
        Birth::Height(height) => {
            let block = chain.block_hash(height).and_then(|hash| chain.find_block(&hash));
            block.map_or(1, |block| block.time)
        }
    }
}

/// Core's text without the descriptor, which can have secret keys. The command adds it.
// Core: wallet/rpc/backup.cpp:1796
fn could_not_add() -> WalletError {
    WalletError::Wallet("Could not add descriptor".into())
}

pub(crate) fn refused(error: ImportError) -> WalletError {
    match error {
        // The command has parsed it before. The parser's text can have a mistyped secret key.
        ImportError::Parse(_) => {
            WalletError::InvalidAddressOrKey("The descriptor cannot be parsed".into())
        }
        ImportError::NextIndex
        | ImportError::Range
        | ImportError::NoRange
        | ImportError::CurrentRange {
            ..
        } => WalletError::InvalidParameter(error.to_string()),
        ImportError::Other => WalletError::Misc(error.to_string()),
        ImportError::TopUp(TopUpError::Changed(text)) => WalletError::Misc(text.into()),
        ImportError::TopUp(TopUpError::NoKey) => could_not_add(),
    }
}
