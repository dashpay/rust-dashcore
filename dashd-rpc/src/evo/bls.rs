//! `bls generate` and `bls fromsecret`: Core's stateless BLS key commands.

use dash_pkc::bls::core::{BlsPkElem, BlsPkValue};
use dash_pkc::bls::{BlsScChia, BlsScIetf, BlsSchemeKind, BlsSecretKey, BlsSigId};
use dashd_lockedpool::Secure;
use zeroize::Zeroizing;

use crate::UniValue;
use crate::protocol::{RPC_INVALID_PARAMETER, RpcError};
use crate::request::{JsonRpcRequest, param, parse_bool_v};
use crate::server::{Command, RpcServer};

/// The BLS12-381 group order r, big-endian.
const GROUP_ORDER: [u8; 32] = [
    0x73, 0xed, 0xa7, 0x53, 0x29, 0x9d, 0x7d, 0x48, 0x33, 0x39, 0xd8, 0x08, 0x09, 0xa1, 0xd8, 0x05,
    0x53, 0xbd, 0xa4, 0x02, 0xff, 0xfe, 0x5b, 0xfe, 0xff, 0xff, 0xff, 0xff, 0x00, 0x00, 0x00, 0x01,
];

/// A secret key `CBLSSecretKey::SetBytes` holds as valid: not zero and not above r. r itself is
/// valid, as `PrivateKey::FromBytes` rejects only bytes greater than r.
// Core: v24.0.2 src/bls/bls.h:100-122; src/dashbls/src/privatekey.cpp:52-71
fn is_valid_secret(bytes: &[u8; 32]) -> bool {
    *bytes != [0; 32] && *bytes <= GROUP_ORDER
}

/// `ParseBLSSecretKey(hex, name)`: `SetHexStr(hex, false)`, which needs `IsHex` (only hex
/// digits, an even and non-zero count), 32 bytes, and a valid key.
// Core: v24.0.2 src/rpc/evo.cpp:314-323; src/bls/bls.h:149-162; src/util/strencodings.cpp:62-68
pub(super) fn parse_secret(text: &str, name: &str) -> Result<Secure<32>, RpcError> {
    let invalid =
        || RpcError::new(RPC_INVALID_PARAMETER, format!("{name} must be a valid BLS secret key"));
    if text.len() != 64 {
        return Err(invalid());
    }
    let mut secret = Secure::<32>::zeroed();
    let (pairs, _) = text.as_bytes().as_chunks::<2>();
    for (byte, &[hi, lo]) in secret.iter_mut().zip(pairs) {
        let (Some(hi), Some(lo)) = (hex_digit(hi), hex_digit(lo)) else {
            return Err(invalid());
        };
        *byte = hi << 4 | lo;
    }
    if !is_valid_secret(&secret) {
        return Err(invalid());
    }
    Ok(secret)
}

fn hex_digit(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        b'A'..=b'F' => Some(byte - b'A' + 10),
        _ => None,
    }
}

/// `CBLSSecretKey::GetPublicKey()`. The key r multiplies the generator to infinity, which Core
/// holds as a valid public key.
// Core: v24.0.2 src/bls/bls.cpp:112-123; src/dashbls/src/privatekey.cpp:151-163
pub(super) fn public_key(secret: &[u8; 32]) -> BlsPkValue {
    if *secret == GROUP_ORDER {
        return BlsPkElem::from_impl(&BlsPkValue::invalid()).into();
    }
    let scalar = Zeroizing::new(
        BlsSecretKey::<BlsScIetf>::from_bytes(secret).expect("a valid secret below r decodes"),
    );
    BlsPkValue::from_set_bytes_basic(&scalar.public_key().to_bytes())
}

/// `CBLSSecretKey::Sign(hash, legacy)`, serialized in the same scheme. `None` for the key r, which
/// no scalar holds.
// Core: bls/bls.cpp CBLSSecretKey::Sign
pub(super) fn sign(secret: &[u8; 32], hash: &[u8; 32], legacy: bool) -> Option<Vec<u8>> {
    if legacy {
        let scalar = Zeroizing::new(BlsSecretKey::<BlsScChia>::from_bytes(secret).ok()?);
        Some(scalar.sign_digest(hash).to_bytes().to_vec())
    } else {
        let scalar = Zeroizing::new(BlsSecretKey::<BlsScIetf>::from_bytes(secret).ok()?);
        Some(scalar.sign_with(hash, BlsSigId::Basic).to_bytes().to_vec())
    }
}

/// The reply both commands share: `secret`, `public` in the asked scheme, then `scheme`.
// Core: v24.0.2 src/rpc/evo.cpp:2436-2441, :2472-2477
fn key_pair(secret: &[u8; 32], legacy: bool) -> UniValue {
    let public = public_key(secret).to_bytes(BlsSchemeKind::from_legacy(legacy));
    let mut value = UniValue::new_object();
    value.push_kv_end("secret", hex(secret).into());
    value.push_kv_end("public", hex(&public).into());
    value.push_kv_end(
        "scheme",
        if legacy {
            "legacy"
        } else {
            "basic"
        }
        .into(),
    );
    value
}

/// `bls generate ( legacy )`: `CBLSSecretKey::MakeNewKey`, which draws `GetStrongRandBytes`
/// until the bytes are a valid key.
// Core: v24.0.2 src/rpc/evo.cpp:2410-2444; src/bls/bls.cpp:63-80
fn generate(
    request: &JsonRpcRequest,
    legacy_mn: bool,
    permissive_bool: bool,
) -> Result<UniValue, RpcError> {
    let mut secret = Secure::<32>::zeroed();
    loop {
        dashd_random::get_strong_rand_bytes(&mut secret);
        if is_valid_secret(&secret) {
            break;
        }
    }
    let legacy_arg = param(&request.params, 0);
    let legacy = if legacy_arg.is_null() {
        false
    } else {
        if !legacy_mn {
            return Err(RpcError::Runtime(
                "DEPRECATED: Pass config option -deprecatedrpc=legacy_mn to set this argument"
                    .into(),
            ));
        }
        parse_bool_v(legacy_arg, "bls_legacy_scheme", permissive_bool)?
    };
    Ok(key_pair(&secret, legacy))
}

/// `bls fromsecret "secret" ( legacy )`: `legacy` is read before the secret.
// Core: v24.0.2 src/rpc/evo.cpp:2446-2480
fn fromsecret(request: &JsonRpcRequest, permissive_bool: bool) -> Result<UniValue, RpcError> {
    let legacy_arg = param(&request.params, 1);
    let legacy =
        !legacy_arg.is_null() && parse_bool_v(legacy_arg, "bls_legacy_scheme", permissive_bool)?;
    let secret = parse_secret(param(&request.params, 0).get_str()?, "secretKey")?;
    Ok(key_pair(&secret, legacy))
}

fn hex(bytes: &[u8]) -> String {
    crate::descriptor::hex(bytes)
}

/// `bls`, `bls generate` and `bls fromsecret`, with the node's `-deprecatedrpc=legacy_mn` and
/// `-deprecatedrpc=permissive_bool`.
// Core: v24.0.2 src/rpc/evo.cpp:2482-2499, :2539-2541
pub fn register(server: &RpcServer, legacy_mn: bool, permissive_bool: bool) {
    server.append_command(Command::new("bls", |_| {
        Err(RpcError::new(RPC_INVALID_PARAMETER, "Must be a valid command"))
    }));
    server.append_command(Command::new("bls generate", move |request| {
        generate(request, legacy_mn, permissive_bool)
    }));
    server.append_command(Command::new("bls fromsecret", move |request| {
        fromsecret(request, permissive_bool)
    }));
}

#[cfg(test)]
mod tests;
