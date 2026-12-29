//! The script reads descriptors, signing and the RPC's `script_to_univ` share.

const OP_PUSHDATA1: u8 = 0x4c;
const OP_PUSHDATA2: u8 = 0x4d;
const OP_PUSHDATA4: u8 = 0x4e;

/// `GetScriptOp`: the next opcode and its push data, advancing `pc`; `None` where the script
/// ends or a push runs past its end.
// Core: script/script.cpp:259-310
pub fn get_op<'a>(pc: &mut &'a [u8]) -> Option<(u8, &'a [u8])> {
    let (&opcode, rest) = pc.split_first()?;
    let (size, rest) = match opcode {
        0..OP_PUSHDATA1 => (usize::from(opcode), rest),
        OP_PUSHDATA1 => (usize::from(*rest.first()?), &rest[1..]),
        OP_PUSHDATA2 => {
            let (n, rest) = rest.split_first_chunk::<2>()?;
            (usize::from(u16::from_le_bytes(*n)), rest)
        }
        OP_PUSHDATA4 => {
            let (n, rest) = rest.split_first_chunk::<4>()?;
            (usize::try_from(u32::from_le_bytes(*n)).ok()?, rest)
        }
        _ => {
            *pc = rest;
            return Some((opcode, &[]));
        }
    };
    let data = rest.get(..size)?;
    *pc = &rest[size..];
    Some((opcode, data))
}

/// `TxoutType`, as `Solver` classifies a script.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TxoutType {
    Nonstandard,
    Pubkey,
    PubkeyHash,
    ScriptHash,
    Multisig,
    NullData,
}

impl TxoutType {
    /// `GetTxnOutputType`.
    // Core: script/standard.cpp:29-40
    pub fn name(self) -> &'static str {
        match self {
            TxoutType::Nonstandard => "nonstandard",
            TxoutType::Pubkey => "pubkey",
            TxoutType::PubkeyHash => "pubkeyhash",
            TxoutType::ScriptHash => "scripthash",
            TxoutType::Multisig => "multisig",
            TxoutType::NullData => "nulldata",
        }
    }
}

/// `Solver`'s type: P2SH first, then a data carrier (`OP_RETURN` and pushes only), P2PK, P2PKH,
/// and a multisig.
// Core: script/standard.cpp:115-159
pub fn solver(script: &[u8]) -> TxoutType {
    crate::sign::solver_solutions(script).0
}

/// `IsHex(str)` then `ParseHex(str)`: a non-empty, even run of hex digits.
// Core: util/strencodings.cpp:62-68, 81-97
pub fn parse_hex(hex: &str) -> Option<Vec<u8>> {
    if hex.is_empty() || !hex.len().is_multiple_of(2) || !hex.bytes().all(|c| c.is_ascii_hexdigit())
    {
        return None;
    }
    let digit = |c: u8| char::from(c).to_digit(16).expect("a hex digit") as u8;
    Some(
        hex.as_bytes()
            .as_chunks::<2>()
            .0
            .iter()
            .map(|[hi, lo]| digit(*hi) << 4 | digit(*lo))
            .collect(),
    )
}
