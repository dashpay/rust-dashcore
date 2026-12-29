//! One JSON-RPC call (`JSONRPCRequest`, `rpc/request.cpp`).

pub(crate) use dash_signing::script::parse_hex;

use crate::UniValue;
use crate::protocol::{RPC_INVALID_PARAMETER, RPC_INVALID_REQUEST, RpcError};

/// Core's `JSONRPCRequest`.
#[derive(Clone, Debug)]
pub struct JsonRpcRequest {
    pub id: UniValue,
    pub method: String,
    /// An array, or an object of named arguments.
    pub params: UniValue,
    /// The HTTP request's URI (`/`, `/wallet/<name>`).
    pub uri: String,
    pub auth_user: String,
    /// The client, as `ToStringAddrPort` prints it.
    pub peer_addr: String,
}

impl Default for JsonRpcRequest {
    fn default() -> Self {
        JsonRpcRequest {
            id: UniValue::Null,
            method: String::new(),
            params: UniValue::Null,
            uri: String::new(),
            auth_user: String::new(),
            peer_addr: String::new(),
        }
    }
}

impl JsonRpcRequest {
    /// Core's `JSONRPCRequest::parse`. `log_ips` is `-logips`.
    // Core: rpc/request.cpp:170-199
    pub fn parse(&mut self, value: &UniValue, log_ips: bool) -> Result<(), RpcError> {
        let UniValue::Obj(request) = value else {
            return Err(RpcError::new(RPC_INVALID_REQUEST, "Invalid Request object"));
        };
        // Parse id now so errors from here on are reported with it.
        self.id = find_value(request, "id").clone();
        self.method = match find_value(request, "method") {
            UniValue::Null => return Err(RpcError::new(RPC_INVALID_REQUEST, "Missing method")),
            UniValue::Str(m) => m.clone(),
            _ => return Err(RpcError::new(RPC_INVALID_REQUEST, "Method must be a string")),
        };
        if self.method != "getblocktemplate" {
            let method = sanitize_string(&self.method);
            if log_ips {
                tracing::debug!(
                    target: "rpc",
                    "ThreadRPCServer method={method} user={} peeraddr={}",
                    self.auth_user,
                    self.peer_addr
                );
            } else {
                tracing::debug!(target: "rpc", "ThreadRPCServer method={method} user={}", self.auth_user);
            }
        }
        self.params = match find_value(request, "params") {
            p @ (UniValue::Arr(_) | UniValue::Obj(_)) => p.clone(),
            UniValue::Null => UniValue::new_array(),
            _ => {
                return Err(RpcError::new(
                    RPC_INVALID_REQUEST,
                    "Params must be an array or object",
                ));
            }
        };
        Ok(())
    }

    /// Core's `JSONRPCRequest::squashed`: `<method> <sub>` called as `<method><sub>` with the
    /// sub-command dropped from the arguments. Core takes the first *value*, so named arguments
    /// lose their names here, as in Core.
    // Core: rpc/request.cpp:201-213
    pub fn squashed(&self) -> Result<JsonRpcRequest, RpcError> {
        let values = values(&self.params);
        let Some(first) = values.first() else {
            return Ok(self.clone());
        };
        let mut new_request = self.clone();
        new_request.method = format!("{}{}", self.method, first.get_str()?);
        new_request.params = UniValue::Arr(values[1..].iter().map(|v| (*v).clone()).collect());
        Ok(new_request)
    }
}

/// Core's `UniValue::find_value`: the first member named `key`, or null.
pub fn find_value<'a>(object: &'a [(String, UniValue)], key: &str) -> &'a UniValue {
    object.iter().find(|(k, _)| k == key).map_or(&UniValue::Null, |(_, v)| v)
}

/// Core's `UniValue::getValues` without the type check: the elements of an array or the values
/// of an object, empty otherwise.
pub fn values(v: &UniValue) -> Vec<&UniValue> {
    v.get_values().unwrap_or_default()
}

/// Core's `UniValue::operator[](size_t)`: the `i`th element or value, null past the end and for
/// scalars.
pub fn param(v: &UniValue, i: usize) -> &UniValue {
    match v {
        UniValue::Arr(a) => a.get(i).unwrap_or(&UniValue::Null),
        UniValue::Obj(o) => o.get(i).map_or(&UniValue::Null, |(_, v)| v),
        _ => &UniValue::Null,
    }
}

pub fn bad_block_arg(name: &str, value: &UniValue) -> RpcError {
    RpcError::Runtime(format!(
        "{name} must be a block hash or chain height and not {}",
        value.get_val_str()
    ))
}

/// Parses a boolean with Core's optional legacy coercions.
// Core: rpc/util.cpp:114-140
pub fn parse_bool_v(v: &UniValue, name: &str, permissive: bool) -> Result<bool, RpcError> {
    if let UniValue::Bool(value) = v {
        return Ok(*value);
    }
    if !permissive {
        return Err(RpcError::new(
            RPC_INVALID_PARAMETER,
            format!(
                "{name} must be a JSON boolean. Pass -deprecatedrpc=permissive_bool to allow legacy boolean parsing."
            ),
        ));
    }
    let text = match v {
        UniValue::Num(_) => get_int_i32(v)?.to_string(),
        UniValue::Str(s) => s.to_ascii_lowercase(),
        _ => String::new(),
    };
    match text.as_str() {
        "true" | "yes" | "1" => Ok(true),
        "false" | "no" | "0" => Ok(false),
        _ => Err(RpcError::new(
            RPC_INVALID_PARAMETER,
            format!("{name} must be true, false, yes, no, 1 or 0 (not '{text}')"),
        )),
    }
}

/// Core's `SanitizeString(str, SAFE_CHARS_DEFAULT)`: drops every byte outside the safe set.
// Core: util/strencodings.cpp:21-37
pub fn sanitize_string(s: &str) -> String {
    const SAFE: &str = " abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789.,;-_/:?@()";
    s.chars().filter(|c| SAFE.contains(*c)).collect()
}

/// Core's `SanitizeString(str, SAFE_CHARS_URI)`.
pub fn sanitize_uri(s: &str) -> String {
    const SAFE: &str =
        "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789!*'();:@&=+$,/?#[]-_.~%";
    s.chars().filter(|c| SAFE.contains(*c)).collect()
}

/// Core's `UniValue::getInt<int>`: a number whose whole text is an `int`. A value of another
/// type is a `type_error`; a number that is not an `int` a plain `runtime_error`.
pub fn get_int_i32(v: &UniValue) -> Result<i32, RpcError> {
    i32::try_from(get_int_i64(v)?)
        .map_err(|_| RpcError::Runtime("JSON integer out of range".into()))
}

/// Core's `UniValue::getInt<uint64_t>`: `from_chars` over the whole number's text, so a sign,
/// a fraction or an exponent is "JSON integer out of range".
// Core: univalue/include/univalue.h:136-147
pub fn get_int_u64(v: &UniValue) -> Result<u64, RpcError> {
    if !v.is_num() {
        v.get_int64()?;
    }
    let text = v.get_val_str();
    text.bytes()
        .all(|c| c.is_ascii_digit())
        .then(|| text.parse().ok())
        .flatten()
        .ok_or_else(|| RpcError::Runtime("JSON integer out of range".into()))
}

/// Core's `UniValue::getInt<uint32_t>`, as [`get_int_u64`] for a `uint32_t`.
// Core: univalue/include/univalue.h:136-147
pub fn get_int_u32(v: &UniValue) -> Result<u32, RpcError> {
    u32::try_from(get_int_u64(v)?)
        .map_err(|_| RpcError::Runtime("JSON integer out of range".into()))
}

/// Core's `UniValue::getInt<uint16_t>`, as [`get_int_u64`] for a `uint16_t`.
// Core: univalue/include/univalue.h:136-147
pub fn get_int_u16(v: &UniValue) -> Result<u16, RpcError> {
    u16::try_from(get_int_u64(v)?)
        .map_err(|_| RpcError::Runtime("JSON integer out of range".into()))
}

/// Core's `UniValue::getInt<uint8_t>`, as [`get_int_u64`] for a `uint8_t`.
// Core: univalue/include/univalue.h:136-147
pub fn get_int_u8(v: &UniValue) -> Result<u8, RpcError> {
    u8::try_from(get_int_u64(v)?).map_err(|_| RpcError::Runtime("JSON integer out of range".into()))
}

/// Core's `UniValue::getInt<int64_t>`, as [`get_int_i32`] for an `int64_t`.
// Core: univalue/include/univalue.h:136-147
pub fn get_int_i64(v: &UniValue) -> Result<i64, RpcError> {
    if !v.is_num() {
        v.get_int64()?;
    }
    v.get_int64().map_err(|e| RpcError::Runtime(e.0))
}

/// Core's `ParseHexV(v, name)`: a non-empty string of pairs of hex digits (anything else, a
/// non-string too, is refused with the string as given), as `ParseHex` reads it.
// Core: rpc/util.cpp:100-108; util/strencodings.cpp:69-78 IsHex
pub(crate) fn parse_hex_v(v: &UniValue, name: &str) -> Result<Vec<u8>, RpcError> {
    let s = if v.is_str() {
        v.get_str()?
    } else {
        ""
    };
    parse_hex(s).ok_or_else(|| {
        RpcError::new(
            RPC_INVALID_PARAMETER,
            format!("{name} must be hexadecimal string (not '{s}')"),
        )
    })
}

/// `UniValue::get_array`'s elements, or its `type_error`.
pub fn get_array(v: &UniValue) -> Result<&[UniValue], RpcError> {
    match v {
        UniValue::Arr(values) => Ok(values),
        other => Err(type_error(other, "array")),
    }
}

/// `UniValue::get_obj`'s members, or its `type_error`.
pub fn get_obj(v: &UniValue) -> Result<&[(String, UniValue)], RpcError> {
    match v {
        UniValue::Obj(members) => Ok(members),
        other => Err(type_error(other, "object")),
    }
}

/// `UniValue::checkType`'s `type_error`, which `ExecuteCommand` answers as `RPC_TYPE_ERROR`.
// Core: univalue/lib/univalue.cpp checkType; rpc/server.cpp:538-539
pub(crate) fn type_error(v: &UniValue, expected: &str) -> RpcError {
    RpcError::Type(format!(
        "JSON value of type {} is not of expected type {expected}",
        v.value_type().name()
    ))
}

/// Core's `uint256S`, in the blob's own (little-endian) byte order: leading spaces and a `0x`
/// skipped, then the hex digits up to the first other character, read from the last; digits
/// past 64 are dropped from the front, and anything else reads as zero.
// Core: uint256.cpp:20-44 (SetHex), util/strencodings.h:236-239 (IsSpace)
pub fn uint256_s(s: &str) -> [u8; 32] {
    // `IsSpace`: ' ', '\t', '\n', '\v', '\f' and '\r'.
    let s = s.trim_start_matches(|c| matches!(c, ' ' | '\t'..='\r'));
    let s = s.strip_prefix("0x").or_else(|| s.strip_prefix("0X")).unwrap_or(s);
    let digits: Vec<u8> =
        s.bytes().map_while(|c| char::from(c).to_digit(16).map(|d| d as u8)).collect();
    let mut blob = [0; 32];
    for (byte, pair) in blob.iter_mut().zip(digits.rchunks(2)) {
        *byte = match *pair {
            [hi, lo] => hi << 4 | lo,
            [lo] => lo,
            _ => unreachable!("rchunks(2)"),
        };
    }
    blob
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Core's `uint256S` checks (`src/test/uint256_tests.cpp:99-107`, `:300-310`) and its edges:
    /// the digits read from the last, odd counts, a `0X`, `\v`, and digits past 64.
    #[test]
    fn uint256_s_matches_core() {
        let hex =
            |blob: [u8; 32]| blob.iter().rev().map(|b| format!("{b:02x}")).collect::<String>();
        let r1 = "7d1de5eaf9b156d53208f033b5aa8122d2d2355d5e12292b121156cfdb4a529c";
        for s in [r1.to_owned(), format!("0x{r1}"), format!("   0x{r1}   "), format!("0X{r1}zz")] {
            assert_eq!(hex(uint256_s(&s)), r1, "{s:?}");
        }
        let twelve = format!("{}12", "0".repeat(62));
        for s in ["12", "12\0", "0x12", " 0x12", " 12", "\x0b\t12", "0012"] {
            assert_eq!(hex(uint256_s(s)), twelve, "{s:?}");
        }
        assert_eq!(hex(uint256_s("123")), format!("{}123", "0".repeat(61)));
        for zero in ["", "0", "0x", "x12", "- 12", "0x 12", "0 x12"] {
            assert_eq!(uint256_s(zero), [0; 32], "{zero:?}");
        }
        // 66 digits: the first two are dropped.
        assert_eq!(hex(uint256_s(&format!("ab{r1}"))), r1);
    }
}
