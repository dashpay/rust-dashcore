// SPDX-License-Identifier: MIT

//! Script to address-index classification.

use crate::hash::hash160;
use crate::script::opcodes::{OP_CHECKSIG, OP_DUP, OP_EQUALVERIFY, OP_HASH160};
use crate::script::parse::is_pay_to_script_hash;

/// Core's `AddressType`.
///
/// Discriminants match Core. Ordering is the underlying byte, so `Unknown` is first.
// Core: v24.0.2 src/index/addressindex_types.h:25-30
#[repr(u8)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum AddressType {
    #[default]
    Unknown = 0,
    P2pkOrP2pkh = 1,
    P2sh = 2,
}

impl TryFrom<u8> for AddressType {
    type Error = u8;

    /// Decodes a discriminant. Any byte other than 0, 1 or 2 is rejected.
    // Core: v24.0.2 src/index/addressindex_types.h:25-30
    fn try_from(byte: u8) -> Result<Self, u8> {
        match byte {
            0 => Ok(Self::Unknown),
            1 => Ok(Self::P2pkOrP2pkh),
            2 => Ok(Self::P2sh),
            other => Err(other),
        }
    }
}

/// Core's `AddressBytesFromScript`.
///
/// P2SH yields script bytes 2..22, P2PKH bytes 3..23, and P2PK the Hash160 of the
/// pubkey bytes between the leading opcode and the trailing `OP_CHECKSIG`.
// Core: v24.0.2 src/index/addressindex_util.cpp:12-29
pub fn address_bytes_from_script(script: &[u8]) -> Option<(AddressType, [u8; 20])> {
    if is_pay_to_script_hash(script) {
        Some((AddressType::P2sh, copy_at(script, 2)))
    } else if is_pay_to_public_key_hash(script) {
        Some((AddressType::P2pkOrP2pkh, copy_at(script, 3)))
    } else if is_pay_to_public_key(script) {
        Some((AddressType::P2pkOrP2pkh, hash160(&script[1..script.len() - 1])))
    } else {
        None
    }
}

fn copy_at(script: &[u8], at: usize) -> [u8; 20] {
    let mut out = [0; 20];
    out.copy_from_slice(&script[at..at + 20]);
    out
}

// Core: v24.0.2 src/script/script.cpp:202-211 CScript::IsPayToPublicKeyHash
fn is_pay_to_public_key_hash(script: &[u8]) -> bool {
    script.len() == 25
        && script[0] == OP_DUP
        && script[1] == OP_HASH160
        && script[2] == 0x14
        && script[23] == OP_EQUALVERIFY
        && script[24] == OP_CHECKSIG
}

// Core: v24.0.2 src/script/script.cpp:222-235 CScript::IsPayToPublicKey
fn is_pay_to_public_key(script: &[u8]) -> bool {
    if script.len() == 35 {
        return (script[1] == 0x02 || script[1] == 0x03) && script[34] == OP_CHECKSIG;
    }
    if script.len() == 67 {
        return script[1] == 0x04 && script[66] == OP_CHECKSIG;
    }
    false
}

#[cfg(test)]
mod tests {
    use crate::hash::hash160;
    use crate::script::opcodes::{
        OP_CHECKMULTISIG, OP_CHECKSIG, OP_DUP, OP_EQUAL, OP_EQUALVERIFY, OP_HASH160, OP_RETURN,
    };
    use dash_core_vectors::hex::parse_hex;

    use super::*;

    fn hash20(hex: &str) -> [u8; 20] {
        parse_hex(hex).try_into().unwrap()
    }

    fn p2pkh(hash: &[u8; 20]) -> Vec<u8> {
        let mut script = vec![OP_DUP, OP_HASH160, 0x14];
        script.extend_from_slice(hash);
        script.extend_from_slice(&[OP_EQUALVERIFY, OP_CHECKSIG]);
        script
    }

    fn p2sh(hash: &[u8; 20]) -> Vec<u8> {
        let mut script = vec![OP_HASH160, 0x14];
        script.extend_from_slice(hash);
        script.push(OP_EQUAL);
        script
    }

    fn p2pk(key: &[u8]) -> Vec<u8> {
        let mut script = Vec::with_capacity(key.len() + 2);
        script.push(key.len() as u8);
        script.extend_from_slice(key);
        script.push(OP_CHECKSIG);
        script
    }

    #[test]
    fn address_type_bytes_and_order_match_core() {
        assert_eq!(AddressType::Unknown as u8, 0);
        assert_eq!(AddressType::P2pkOrP2pkh as u8, 1);
        assert_eq!(AddressType::P2sh as u8, 2);
        assert!(AddressType::Unknown < AddressType::P2pkOrP2pkh);
        assert!(AddressType::P2pkOrP2pkh < AddressType::P2sh);
        for byte in 0..=2 {
            assert_eq!(AddressType::try_from(byte).unwrap() as u8, byte);
        }
        for byte in [3, 4, 127, 255] {
            assert_eq!(AddressType::try_from(byte), Err(byte));
        }
    }

    #[test]
    fn classifies_p2pkh_p2sh_and_p2pk() {
        let pkh = [0x11; 20];
        assert_eq!(address_bytes_from_script(&p2pkh(&pkh)), Some((AddressType::P2pkOrP2pkh, pkh)));
        let sh = [0x22; 20];
        assert_eq!(address_bytes_from_script(&p2sh(&sh)), Some((AddressType::P2sh, sh)));

        let compressed: Vec<u8> = std::iter::once(0x02).chain(0u8..32).collect();
        assert_eq!(compressed.len(), 33);
        assert_eq!(
            address_bytes_from_script(&p2pk(&compressed)),
            Some((AddressType::P2pkOrP2pkh, hash20("4ee1a90caa1874aa7dd2e0013a6da5cd7844aec5")))
        );
        let mut odd = compressed.clone();
        odd[0] = 0x03;
        assert_eq!(address_bytes_from_script(&p2pk(&odd)).unwrap().0, AddressType::P2pkOrP2pkh);
        assert_eq!(address_bytes_from_script(&p2pk(&odd)).unwrap().1, hash160(&odd));

        let uncompressed: Vec<u8> = std::iter::once(0x04).chain(0u8..64).collect();
        assert_eq!(uncompressed.len(), 65);
        assert_eq!(
            address_bytes_from_script(&p2pk(&uncompressed)),
            Some((AddressType::P2pkOrP2pkh, hash20("5d033ff9cc1148a0c86883aba10761aa0bcc56ba")))
        );

        let mut loose = p2pk(&compressed);
        loose[0] = 0x00;
        assert_eq!(
            address_bytes_from_script(&loose),
            Some((AddressType::P2pkOrP2pkh, hash160(&loose[1..loose.len() - 1])))
        );
    }

    #[test]
    fn rejects_scripts_that_are_not_address_index_keys() {
        assert_eq!(address_bytes_from_script(&[]), None);
        assert_eq!(address_bytes_from_script(&[OP_RETURN]), None);
        assert_eq!(address_bytes_from_script(&[OP_RETURN, 0x01, 0xff]), None);

        let key: Vec<u8> = std::iter::once(0x02).chain(0u8..32).collect();
        let mut multisig = vec![0x52, key.len() as u8];
        multisig.extend_from_slice(&key);
        multisig.extend_from_slice(&[key.len() as u8]);
        multisig.extend_from_slice(&key);
        multisig.extend_from_slice(&[0x52, OP_CHECKMULTISIG]);
        assert_eq!(address_bytes_from_script(&multisig), None);

        let mut short = p2pkh(&[0x11; 20]);
        short.pop();
        assert_eq!(short.len(), 24);
        assert_eq!(address_bytes_from_script(&short), None);
        short.push(OP_CHECKSIG);
        short.push(0);
        assert_eq!(short.len(), 26);
        assert_eq!(address_bytes_from_script(&short), None);

        let mut bad_prefix = p2pk(&key);
        bad_prefix[1] = 0x04;
        assert_eq!(address_bytes_from_script(&bad_prefix), None);
        let mut uncompressed = p2pk(&std::iter::once(0x04).chain(0u8..64).collect::<Vec<_>>());
        uncompressed[1] = 0x02;
        assert_eq!(address_bytes_from_script(&uncompressed), None);
    }
}
