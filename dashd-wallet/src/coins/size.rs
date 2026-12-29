//! The size a signature will take: Core's dummy signing, whose bytes only count.

use std::collections::BTreeMap;

use dash_consensus::primitives::compact_size_len;
use dash_signing::key_io::{Key, hash160};
use dash_signing::sign::{
    DummyCreator, DummyMaximumCreator, KeyId, ScriptId, SignatureCreator, SignatureData,
    SigningProvider, produce_signature,
};
use dashd_wallet_api::SolvingData;

/// An input's outpoint and sequence.
const INPUT_OVERHEAD: usize = 40;

/// What is public about a script, by id.
struct Solving<'a> {
    scripts: BTreeMap<ScriptId, &'a [u8]>,
    pubkeys: BTreeMap<KeyId, &'a [u8]>,
}

impl<'a> Solving<'a> {
    fn new(data: &'a SolvingData) -> Solving<'a> {
        let by_id = |bytes: &'a [u8]| (hash160(bytes), bytes);
        Solving {
            scripts: data.redeem_scripts.iter().map(|script| by_id(script)).collect(),
            pubkeys: data.pubkeys.iter().map(|key| by_id(&key.pubkey)).collect(),
        }
    }
}

impl SigningProvider for Solving<'_> {
    fn get_key(&self, _: &KeyId) -> Option<&Key> {
        None
    }

    fn get_cscript(&self, id: &ScriptId) -> Option<&[u8]> {
        self.scripts.get(id).copied()
    }

    fn get_pubkey(&self, id: &KeyId) -> Option<Vec<u8>> {
        self.pubkeys.get(id).map(|key| key.to_vec())
    }
}

pub(crate) fn input_size(script_sig: usize) -> usize {
    INPUT_OVERHEAD + compact_size_len(script_sig as u64) + script_sig
}

/// `CalculateMaximumSignedInputSize`: the size of an input that spends `script`, `None` when it
/// cannot be solved. `max_sig` counts signatures with a high R, as for a key another signer has.
// Core: wallet/spend.cpp:37-52, wallet/wallet.cpp:1859 DummySignInput
pub(crate) fn max_signed_input_size(
    script: &[u8],
    solving: &SolvingData,
    max_sig: bool,
) -> Option<usize> {
    let creator: &dyn SignatureCreator = if max_sig {
        &DummyMaximumCreator
    } else {
        &DummyCreator
    };
    let mut data = SignatureData::default();
    produce_signature(&Solving::new(solving), creator, script, &mut data)
        .then(|| input_size(data.script_sig.len()))
}
