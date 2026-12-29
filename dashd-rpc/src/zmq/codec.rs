//! The ZMTP 3.x wire forms rdashd's PUB socket reads and writes: the greeting, frames, commands
//! and READY's metadata (RFC 23/ZMTP, RFC 37/ZMTP 3.1).

use super::CloseReason;

/// The greeting's length (RFC 23 §"The Greeting").
pub const GREETING_LEN: usize = 64;

/// The largest inbound frame body, data or command, a peer may send. A SUB sends only READY,
/// subscriptions and heartbeats; READY with a 255-byte `Identity` takes 293 bytes.
pub const MAX_FRAME: usize = 512;

/// The longest frame header: flags and an 8-byte size (RFC 23 §"Framing").
pub const MAX_HEADER: usize = 9;

/// RFC 23 §"Framing": the flags byte's bits; the other five are reserved and zero.
pub const MORE: u8 = 0x01;
pub const LONG: u8 = 0x02;
pub const COMMAND: u8 = 0x04;
const RESERVED: u8 = !(MORE | LONG | COMMAND);

/// RFC 23 §"The Greeting": offsets of its fields.
const VERSION_MAJOR: usize = 10;
const VERSION_MINOR: usize = 11;
const MECHANISM: usize = 12;
const AS_SERVER: usize = 32;
const FILLER: usize = 33;

/// The mechanism this codec serves, zero-padded to 20 bytes (RFC 23 §"The NULL Security
/// Mechanism").
const NULL_MECHANISM: &[u8; 20] = b"NULL\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0";

/// rdashd's greeting (RFC 23 §"The Greeting"): signature `0xFF`, 8 padding bytes, `0x7F`;
/// version 3.1 (RFC 37); mechanism `NULL`; as-server 0; 31 filler zeros.
pub fn greeting() -> [u8; GREETING_LEN] {
    let mut g = [0; GREETING_LEN];
    g[0] = 0xFF;
    g[9] = 0x7F;
    g[VERSION_MAJOR] = 3;
    g[VERSION_MINOR] = 1;
    g[MECHANISM..AS_SERVER].copy_from_slice(NULL_MECHANISM);
    g
}

/// Checks every field of a peer's greeting that `prefix` holds in full, in wire order, so that a
/// peer this codec cannot serve is refused as soon as the deciding byte arrives, without the rest
/// (a ZMTP 1.0 or 2.0 peer never sends it). RFC 23 §"Version Negotiation": major versions 3 and
/// up are accepted; 1.0 (signature byte 9 bit 0 clear) and 2.0 (major 1 or 2) are not.
pub(super) fn check_greeting(prefix: &[u8]) -> Result<(), CloseReason> {
    let at = |i: usize| prefix.get(i).copied();
    if at(0).is_some_and(|b| b != 0xFF) || at(9).is_some_and(|b| b != 0x7F) {
        return Err(CloseReason::Signature);
    }
    if let Some(major) = at(VERSION_MAJOR).filter(|&m| m < 3) {
        return Err(CloseReason::Version(major));
    }
    let mech = prefix.get(MECHANISM..prefix.len().min(AS_SERVER)).unwrap_or_default();
    if !NULL_MECHANISM.starts_with(mech) {
        return Err(CloseReason::Mechanism);
    }
    if at(AS_SERVER).is_some_and(|b| b > 1)
        || prefix.get(FILLER..).is_some_and(|f| f.iter().any(|&b| b != 0))
    {
        return Err(CloseReason::Greeting);
    }
    Ok(())
}

/// Whether a peer's complete greeting asks for ZMTP 3.0 rules: RFC 37 §"Version Negotiation", a
/// 3.1 peer talking to a 3.0 peer uses 3.0's (subscriptions as messages); later ones get 3.1.
pub(super) fn is_zmtp_3_0(greeting: &[u8]) -> bool {
    greeting[VERSION_MAJOR] == 3 && greeting[VERSION_MINOR] == 0
}

/// The length of the frame header whose first byte is `flags`, after checking them (RFC 23 §"Framing": reserved bits zero; a command has no MORE).
pub(super) fn header_len(flags: u8) -> Result<usize, CloseReason> {
    if flags & RESERVED != 0 || flags & (COMMAND | MORE) == COMMAND | MORE {
        return Err(CloseReason::Flags);
    }
    Ok(if flags & LONG != 0 {
        MAX_HEADER
    } else {
        2
    })
}

/// The body size a complete header declares, refused over [`MAX_FRAME`] before anything is
/// buffered for it.
pub(super) fn body_len(header: &[u8]) -> Result<usize, CloseReason> {
    let size = header.get(1..).unwrap_or_default().iter().fold(0, |n, &b| n << 8 | u64::from(b));
    usize::try_from(size).ok().filter(|&n| n <= MAX_FRAME).ok_or(CloseReason::FrameTooLarge)
}

/// Appends a frame header (RFC 23 §"Framing"): the short form for sizes up to 255, else LONG with
/// a big-endian 8-byte size.
fn put_header(out: &mut Vec<u8>, flags: u8, len: usize) {
    match u8::try_from(len) {
        Ok(short) => out.extend([flags, short]),
        Err(_) => {
            out.push(flags | LONG);
            out.extend((len as u64).to_be_bytes());
        }
    }
}

/// Appends a command frame (RFC 23 §"Commands"): the name's length, the name, the data.
pub(super) fn put_command(out: &mut Vec<u8>, name: &[u8], data: &[&[u8]]) {
    let len = 1 + name.len() + data.iter().map(|d| d.len()).sum::<usize>();
    put_header(out, COMMAND, len);
    out.push(name.len() as u8);
    out.extend_from_slice(name);
    data.iter().for_each(|d| out.extend_from_slice(d));
}

/// Appends rdashd's READY (RFC 23 §"The NULL Security Mechanism"): the metadata property
/// `Socket-Type: PUB` (RFC 23 §"Socket Type Property").
pub(super) fn put_ready(out: &mut Vec<u8>) {
    let name = b"Socket-Type";
    let value = b"PUB";
    let prop = [&[name.len() as u8][..], name, &(value.len() as u32).to_be_bytes(), value];
    put_command(out, b"READY", &prop);
}

/// A command frame's body split into name and data (RFC 23 §"Commands").
pub(super) fn split_command(body: &[u8]) -> Result<(&[u8], &[u8]), CloseReason> {
    let (&len, rest) = body.split_first().ok_or(CloseReason::Command)?;
    let len = usize::from(len);
    if len == 0 || rest.len() < len {
        return Err(CloseReason::Command);
    }
    Ok(rest.split_at(len))
}

/// The `Socket-Type` value of a READY's metadata (RFC 23 §"The NULL Security Mechanism": a list
/// of a 1-byte-length name and a 4-byte big-endian-length value). Names compare without case;
/// properties other than `Socket-Type` are skipped. A malformed list, a missing `Socket-Type`
/// or two of them are refused.
pub(super) fn socket_type(mut metadata: &[u8]) -> Result<&[u8], CloseReason> {
    let mut found = None;
    while let Some((&name_len, rest)) = metadata.split_first() {
        let name_len = usize::from(name_len);
        let (name, rest) = rest.split_at_checked(name_len).ok_or(CloseReason::Command)?;
        let (len, rest) = rest.split_first_chunk::<4>().ok_or(CloseReason::Command)?;
        let len = usize::try_from(u32::from_be_bytes(*len)).map_err(|_| CloseReason::Command)?;
        let (value, rest) = rest.split_at_checked(len).ok_or(CloseReason::Command)?;
        let name_char = |c: &u8| c.is_ascii_alphanumeric() || b"-_.+".contains(c);
        if name.is_empty() || !name.iter().all(name_char) {
            return Err(CloseReason::Command);
        }
        if name.eq_ignore_ascii_case(b"Socket-Type") && found.replace(value).is_some() {
            return Err(CloseReason::Command);
        }
        metadata = rest;
    }
    found.ok_or(CloseReason::Command)
}

/// Appends one multipart message (RFC 23 §"Framing"): a data frame per part, MORE on all but the
/// last.
pub fn encode_multipart(out: &mut Vec<u8>, parts: &[&[u8]]) {
    for (i, part) in parts.iter().enumerate() {
        put_header(
            out,
            if i + 1 < parts.len() {
                MORE
            } else {
                0
            },
            part.len(),
        );
        out.extend_from_slice(part);
    }
}

/// Appends a notification as Core publishes it: three frames, the topic, the body and the
/// sequence as 4 little-endian bytes.
// Core: v24.0.3 src/zmq/zmqpublishnotifier.cpp:227-242
pub fn encode_notification(out: &mut Vec<u8>, topic: &[u8], body: &[u8], sequence: u32) {
    encode_multipart(out, &[topic, body, &sequence.to_le_bytes()]);
}
