//! Core's `GetQueryParameterFromUri`: libevent's RFC 3986 parser (`evhttp_uri_parse` without
//! flags) for the query, and `evhttp_parse_query_str` for its keys and values.

use super::parse::scan_scheme;

/// `GetQueryParameterFromUri`'s error when the URI does not parse.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct UriParseError;

impl std::fmt::Display for UriParseError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("URI parsing failed, it likely contained RFC 3986 invalid characters")
    }
}

impl std::error::Error for UriParseError {}

/// `GetQueryParameterFromUri`: the decoded value of the first `key` in the query, or none when
/// the query is missing, lacks `key` or does not parse. The URI is read as a C string.
// Core: v24.0.3 src/httpserver.cpp:759-785
pub fn query_parameter_from_uri(uri: &str, key: &str) -> Result<Option<Vec<u8>>, UriParseError> {
    let uri = uri.as_bytes();
    let uri = uri.iter().position(|&b| b == 0).map_or(uri, |nul| &uri[..nul]);
    let query = uri_query(uri).ok_or(UriParseError)?;
    Ok(query.and_then(|q| query_value(q, key.as_bytes())))
}

const SUBDELIMS: &[u8] = b"!$&'()*+,;=";

fn unreserved(b: u8) -> bool {
    b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_' | b'~')
}

fn pct_escape(s: &[u8], i: usize) -> bool {
    s[i] == b'%'
        && s.get(i + 1).is_some_and(u8::is_ascii_hexdigit)
        && s.get(i + 2).is_some_and(u8::is_ascii_hexdigit)
}

/// The length of the longest prefix of unreserved and sub-delims characters, `extra` and `%`
/// escapes: libevent's `end_of_path` (`extra` `:@/`, and `?` after the path), `userinfo_ok`
/// (`:`) and `regname_ok` (none).
fn scan(s: &[u8], extra: &[u8]) -> usize {
    let mut i = 0;
    while i < s.len() {
        if unreserved(s[i]) || SUBDELIMS.contains(&s[i]) || extra.contains(&s[i]) {
            i += 1;
        } else if pct_escape(s, i) {
            i += 3;
        } else {
            break;
        }
    }
    i
}

/// `bracket_addr_ok`: `[` IPv6address `]`, or `[v` 1*HEXDIG `.` *(unreserved / sub-delims /
/// `:`) `]` as libevent counts it.
fn bracket_addr_ok(s: &[u8]) -> bool {
    if s.len() < 3 {
        return false;
    }
    let inner = &s[1..s.len() - 1];
    if let Some(future) = inner.strip_prefix(b"v") {
        let digits = future.iter().take_while(|b| b.is_ascii_hexdigit()).count();
        return digits > 0
            && future.get(digits) == Some(&b'.')
            && future[digits + 1..]
                .iter()
                .all(|&b| unreserved(b) || SUBDELIMS.contains(&b) || b == b':');
    }
    inner.len() < 64
        && std::str::from_utf8(inner).is_ok_and(|a| a.parse::<std::net::Ipv6Addr>().is_ok())
}

/// `parse_authority`: `[userinfo "@"] host [":" port]`, the port at most 65535.
fn authority_ok(a: &[u8]) -> bool {
    let host = match a.iter().position(|&b| b == b'@') {
        Some(at) if scan(&a[..at], b":") != at => return false,
        Some(at) => &a[at + 1..],
        None => a,
    };
    let digits = host.iter().rev().take_while(|b| b.is_ascii_digit()).count();
    let host = match host.len().checked_sub(digits + 1) {
        Some(colon) if host[colon] == b':' => {
            let port = host[colon + 1..]
                .iter()
                .try_fold(0u32, |n, &d| Some(n * 10 + u32::from(d - b'0')).filter(|&n| n <= 65535));
            if port.is_none() {
                return false;
            }
            &host[..colon]
        }
        _ => host,
    };
    if host.len() >= 2 && host[0] == b'[' && host[host.len() - 1] == b']' {
        bracket_addr_ok(host)
    } else {
        scan(host, b"") == host.len()
    }
}

/// `evhttp_uri_parse(uri)` then `evhttp_uri_get_query`: `None` when the URI does not parse,
/// else its query, if any.
// libevent: http.c evhttp_uri_parse_with_flags (2.1.12), flags 0
fn uri_query(uri: &[u8]) -> Option<Option<&[u8]>> {
    let mut rest = uri;
    let scheme = scan_scheme(rest).inspect(|&colon| rest = &rest[colon + 1..]);
    let mut got_authority = false;
    if let Some(after) = rest.strip_prefix(b"//") {
        let end = after.iter().position(|b| b"?#/".contains(b)).unwrap_or(after.len());
        if !authority_ok(&after[..end]) {
            return None;
        }
        rest = &after[end..];
        got_authority = true;
    }
    let (path, mut rest) = rest.split_at(scan(rest, b":@/"));
    let mut query = None;
    if let Some(after) = rest.strip_prefix(b"?") {
        let (q, r) = after.split_at(scan(after, b":@/?"));
        query = Some(q);
        rest = r;
    }
    if let Some(after) = rest.strip_prefix(b"#") {
        rest = &after[scan(after, b":@/?")..];
    }
    let bad_path = if got_authority {
        path.first().is_some_and(|&b| b != b'/')
    } else {
        path.starts_with(b"//")
    };
    // `path_matches_noscheme`: without a scheme, the first segment holds no colon.
    let colon_segment =
        scheme.is_none() && path.iter().find(|&&b| b == b':' || b == b'/') == Some(&b':');
    (rest.is_empty() && !bad_path && !colon_segment).then_some(query)
}

/// `evhttp_parse_query_str`, then Core's search for the first `key`: an argument without `=`
/// or with an empty key clears every argument, and a final empty one ends the list.
// libevent: http.c evhttp_parse_query_impl (2.1.12)
fn query_value(query: &[u8], key: &[u8]) -> Option<Vec<u8>> {
    if query.is_empty() {
        return None;
    }
    let mut found = None;
    for arg in query.strip_suffix(b"&").unwrap_or(query).split(|&b| b == b'&') {
        let eq = arg.iter().position(|&b| b == b'=').filter(|&eq| eq > 0)?;
        if found.is_none() && &arg[..eq] == key {
            found = Some(decode_uri(&arg[eq + 1..]));
        }
    }
    found
}

/// `evhttp_decode_uri_internal(always_decode_plus)`, read back as a C string.
fn decode_uri(s: &[u8]) -> Vec<u8> {
    let hex = |b: u8| char::from(b).to_digit(16).unwrap_or(0) as u8;
    let mut out = Vec::with_capacity(s.len());
    let mut i = 0;
    while i < s.len() {
        let c = match s[i] {
            b'+' => b' ',
            b'%' if pct_escape(s, i) => {
                i += 2;
                hex(s[i - 1]) << 4 | hex(s[i])
            }
            c => c,
        };
        if c == 0 {
            break;
        }
        out.push(c);
        i += 1;
    }
    out
}

#[cfg(test)]
mod tests;
