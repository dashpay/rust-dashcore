//! Scripts: the same bytes. base-sdk types an output's script apart from an input's.

use bitcoin_primitives::script::{ScriptPubKeyBuf, ScriptSigBuf};

use crate::{Script, ScriptBuf};

/// base-sdk's output script.
pub fn script_pubkey_to_base(script: &Script) -> ScriptPubKeyBuf {
    ScriptPubKeyBuf::from_bytes(script.to_bytes())
}

/// This crate's script for an output script of base-sdk's.
pub fn script_pubkey_from_base(script: &ScriptPubKeyBuf) -> ScriptBuf {
    ScriptBuf::from_bytes(script.as_bytes().to_vec())
}

/// base-sdk's input script.
pub fn script_sig_to_base(script: &Script) -> ScriptSigBuf {
    ScriptSigBuf::from_bytes(script.to_bytes())
}

/// This crate's script for an input script of base-sdk's.
pub fn script_sig_from_base(script: &ScriptSigBuf) -> ScriptBuf {
    ScriptBuf::from_bytes(script.as_bytes().to_vec())
}
