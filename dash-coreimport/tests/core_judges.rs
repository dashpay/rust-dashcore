//! The JSON and subnet readers of the net-state files against judges that are not this crate's
//! code (BL-68): Core's own UniValue, whose verdicts `tests/data/univalue-v24` records, and the
//! host's glibc, which is what Core's `WrappedGetAddrInfo` calls.
#![allow(clippy::unwrap_used)] // test code: a malformed fixture is the failure

use dash_coreimport::netstate::{Value, settings};

const CASES: &str = include_str!("data/univalue-v24/cases.txt");

/// `scripts/univalue-judge.cpp`'s `Escape`.
fn escape(bytes: &[u8]) -> String {
    bytes
        .iter()
        .map(|&b| match b {
            b'!'..=b'~' if b != b'%' && b != b')' => char::from(b).to_string(),
            _ => format!("%{b:02X}"),
        })
        .collect()
}

fn unescape(text: &str) -> Vec<u8> {
    let mut out = Vec::new();
    let mut rest = text.as_bytes();
    while let [first, tail @ ..] = rest {
        if *first == b'%' {
            let (code, tail) = tail.split_at(2);
            out.push(u8::from_str_radix(std::str::from_utf8(code).unwrap(), 16).unwrap());
            rest = tail;
        } else {
            out.push(*first);
            rest = tail;
        }
    }
    out
}

/// `scripts/univalue-judge.cpp`'s `Dump`.
fn dump(value: &Value, out: &mut String) {
    let int = |v: Result<i64, String>| v.map_or("-".to_owned(), |n| n.to_string());
    match value {
        Value::Null => out.push_str("null"),
        Value::Bool(b) => out.push_str(if *b {
            "true"
        } else {
            "false"
        }),
        Value::Num(text) => {
            let (small, large) = (int(value.get_i32().map(i64::from)), int(value.get_i64()));
            out.push_str(&format!("num({text},{small},{large})"));
        }
        Value::Str(s) => out.push_str(&format!("str({})", escape(s.as_bytes()))),
        Value::Arr(items) => {
            out.push('[');
            for item in items {
                dump(item, out);
                out.push(';');
            }
            out.push(']');
        }
        Value::Obj(object) => {
            out.push('{');
            for (key, member) in object.entries() {
                out.push_str(&format!("str({})=", escape(key.as_bytes())));
                dump(member, out);
                out.push(';');
            }
            out.push('}');
        }
    }
}

fn verdict(file: &[u8]) -> String {
    let Ok(read) = settings::parse(file) else {
        return "refused".to_owned();
    };
    if read.empty_file {
        return "empty".to_owned();
    }
    let mut out = String::from("{");
    for (key, value) in &read.values {
        out.push_str(&format!("str({})=", escape(key.as_bytes())));
        dump(value, &mut out);
        out.push(';');
    }
    out.push('}');
    out
}

#[test]
fn settings_json_reads_as_cores_univalue() {
    let (mut read, mut refused) = (0, 0);
    for line in CASES.lines() {
        let (document, core) = line.split_once('\t').unwrap();
        let ours = verdict(&unescape(document));
        assert_eq!(ours, core, "{document}");
        if core == "refused" {
            refused += 1;
        } else {
            read += 1;
        }
    }
    assert!(read > 500 && refused > 1_000, "{read} read, {refused} refused");
}

#[cfg(all(target_os = "linux", target_env = "gnu"))]
mod subnet {
    use std::ffi::CString;
    use std::net::Ipv6Addr;

    use dash_coreimport::netstate::subnet::{Subnet, lookup_subnet};

    /// `WrappedGetAddrInfo(name, allow_lookup = false)`: the addresses of glibc's list, IPv4 in
    /// its IPv6-mapped form.
    fn getaddrinfo(name: &CString) -> Vec<Ipv6Addr> {
        let hints = libc::addrinfo {
            ai_flags: libc::AI_NUMERICHOST,
            ai_family: libc::AF_UNSPEC,
            ai_socktype: libc::SOCK_STREAM,
            ai_protocol: libc::IPPROTO_TCP,
            ai_addrlen: 0,
            ai_addr: std::ptr::null_mut(),
            ai_canonname: std::ptr::null_mut(),
            ai_next: std::ptr::null_mut(),
        };
        let mut list: *mut libc::addrinfo = std::ptr::null_mut();
        // SAFETY: a valid C string and hints; the list is freed below.
        if unsafe { libc::getaddrinfo(name.as_ptr(), std::ptr::null(), &hints, &mut list) } != 0 {
            return Vec::new();
        }
        let mut out = Vec::new();
        let mut at = list;
        // SAFETY: getaddrinfo succeeded, so every node is valid until freeaddrinfo and its address
        // matches its family.
        while let Some(node) = unsafe { at.as_ref() } {
            match node.ai_family {
                libc::AF_INET => {
                    let address = unsafe { &*node.ai_addr.cast::<libc::sockaddr_in>() };
                    let octets = address.sin_addr.s_addr.to_ne_bytes();
                    out.push(std::net::Ipv4Addr::from(octets).to_ipv6_mapped());
                }
                libc::AF_INET6 => {
                    let address = unsafe { &*node.ai_addr.cast::<libc::sockaddr_in6>() };
                    out.push(address.sin6_addr.s6_addr.into());
                }
                _ => {}
            }
            at = node.ai_next;
        }
        // SAFETY: `list` came from getaddrinfo.
        unsafe { libc::freeaddrinfo(list) };
        out
    }

    /// `LookupHost(name, fAllowLookup = false)` for a name that is no onion or I2P address: the
    /// network's bytes, 4 for IPv4 and 16 for IPv6.
    fn lookup_host(name: &str) -> Option<Vec<u8>> {
        let bare = name.strip_prefix('[').and_then(|n| n.strip_suffix(']')).unwrap_or(name);
        if name.is_empty() {
            return None;
        }
        // An internal address (fd6b:88c0:8724::/48) is skipped; TORv2's prefix reads as `::`.
        let found = getaddrinfo(&CString::new(bare).ok()?)
            .into_iter()
            .find(|a| a.segments()[..3] != [0xfd6b, 0x88c0, 0x8724])?;
        Some(match found.to_ipv4_mapped() {
            Some(v4) => v4.octets().to_vec(),
            None if found.segments()[..3] == [0xfd87, 0xd87e, 0xeb43] => vec![0; 16],
            None => found.octets().to_vec(),
        })
    }

    /// `LookupSubNet` over glibc: the network and mask bytes of a valid subnet.
    fn judge(text: &str) -> Option<(Vec<u8>, Vec<u8>)> {
        let (host, netmask) = match text.rsplit_once('/') {
            Some((host, netmask)) => (host, Some(netmask)),
            None => (text, None),
        };
        let address = lookup_host(host)?;
        let width = address.len() as u32 * 8;
        let leading_ones = |bits: u32| {
            let all = u128::MAX.checked_shl(128 - bits).unwrap_or(0);
            all.to_be_bytes()[..address.len()].to_vec()
        };
        let mask = match netmask {
            None => leading_ones(width),
            Some(netmask) => {
                // ParseUInt8, else a full netmask.
                let number = netmask.strip_prefix('+').unwrap_or(netmask);
                let digits = !number.is_empty() && number.bytes().all(|b| b.is_ascii_digit());
                match number.trim_start_matches('0') {
                    "" if digits => leading_ones(0),
                    n if digits && n.parse::<u8>().is_ok() => {
                        let bits = n.parse().unwrap();
                        (bits <= width).then(|| leading_ones(bits))?
                    }
                    _ => {
                        let mask = lookup_host(netmask)?;
                        let ones = mask.iter().map(|b| b.count_ones()).sum();
                        (mask.len() == address.len() && mask == leading_ones(ones))
                            .then_some(mask)?
                    }
                }
            }
        };
        Some((address.iter().zip(&mask).map(|(a, m)| a & m).collect(), mask))
    }

    struct Rng(u64);

    impl Rng {
        fn below(&mut self, n: usize) -> usize {
            self.0 ^= self.0 << 13;
            self.0 ^= self.0 >> 7;
            self.0 ^= self.0 << 17;
            (self.0 % n as u64) as usize
        }

        fn pick<'a>(&mut self, from: &[&'a str]) -> &'a str {
            from[self.below(from.len())]
        }
    }

    #[rustfmt::skip]
    const HOSTS: &[&str] = &[
        "1.2.3.4", "1.2.3", "1.2", "16909060", "0x1.2", "0X7F.1", "01.2.3.4", "0x", "1..2", "4294967295",
        "4294967296", "0xffffffff", "1.2.3.4.", "+1", "1.2.3.08", "0", "0177.0.0.1", "255.255.255.256",
        "::", "::1", "::ffff:1.2.3.4", "::1.2.3.4", "1::", "1:2:3:4:5:6:7::", "::2:3:4:5:6:7:8",
        "1:2:3:4:5:6:7:8", "1:2:3:4:5:6:7:8::", "::ffff:01.2.3.4", "ABCD::Ef", "00001::", "1:::2",
        "64:ff9b::1.2.3.4", "2001:db8::", "fc00::1", "fe80::1%1", "fe80::1%lo", "fe80::1%nosuchif",
        "ff02::1%lo", "ff01::1%lo", "2001::1%lo", "fe80::1%+1", "fe80::1%01", "fe80::1%4294967295",
        "fe80::1%4294967296", "fe80::1%", "2001:db8::1%7", "1.2.3.4%1", "fd87:d87e:eb43::1",
        "fd6b:88c0:8724::1", "fd6b:88c0:8725::1", "[::1]", "[1.2.3.4]", "[[::1]]", "[::1]x", "[]", "*",
        "localhost", "",
    ];
    #[rustfmt::skip]
    const MASKS: &[&str] = &[
        "", "0", "8", "24", "32", "33", "64", "128", "129", "255", "256", "+8", "+-8", "-8", "08", "0x18",
        "255.255.0.0", "255.0.255.0", "0xffff0000", "4294967040", "::ffff:255.255.0.0", "ffff:ffff::",
        "ffff:ff00::", "ffff:ff01::", "[255.255.255.0]", "255.255.255.0%1", "ffff::%lo", "/8", "8/16",
        " 8", "8 ", "+", "000000000000000000032", "255.255.255.255", "::", "0.0.0.0", "fe80::%lo",
        "ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff",
    ];

    fn check(text: &str) -> bool {
        let ours = lookup_subnet(text.as_bytes(), false).map(|s| match s {
            Subnet::V4 {
                network,
                mask,
            } => (network.to_vec(), mask.to_vec()),
            Subnet::V6 {
                network,
                mask,
            } => (network.to_vec(), mask.to_vec()),
            other => panic!("{text:?} read as {other:?}"),
        });
        assert_eq!(ours, judge(text), "{text:?}");
        ours.is_some()
    }

    #[test]
    fn subnets_read_as_core_reads_them_through_glibc() {
        const EDITS: &[u8] = b"0123456789abcdefxX.:%/[]+- lo";
        let mut valid = 0;
        let mut texts: Vec<String> = HOSTS.iter().map(|h| h.to_string()).collect();
        texts.extend(HOSTS.iter().flat_map(|h| MASKS.iter().map(move |m| format!("{h}/{m}"))));
        for text in &texts {
            valid += usize::from(check(text));
        }
        let mut rng = Rng(0x9e37_79b9_7f4a_7c15);
        for _ in 0..100_000 {
            let mut text = rng.pick(HOSTS).to_owned();
            if rng.below(4) > 0 {
                text = format!("{text}/{}", rng.pick(MASKS));
            }
            for _ in 0..rng.below(4) {
                let edit = char::from(EDITS[rng.below(EDITS.len())]);
                let at = rng.below(text.len() + 1);
                if rng.below(2) == 0 && at < text.len() {
                    text.remove(at);
                } else {
                    text.insert(at, edit);
                }
            }
            valid += usize::from(check(&text));
        }
        assert!((10_000..90_000).contains(&valid), "{valid} valid");
    }
}
