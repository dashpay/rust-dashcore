//! The host's addresses on Windows, from Winsock and the IP helper library.

use std::ffi::{CStr, CString};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::OnceLock;

use windows_sys::Win32::Foundation::NO_ERROR;
use windows_sys::Win32::NetworkManagement::IpHelper::{
    GetBestRoute, MIB_IPFORWARDROW, MIB_IPROUTE_TYPE_INDIRECT,
};
use windows_sys::Win32::Networking::WinSock::{
    ADDRINFOA, AF_INET, AF_INET6, AF_UNSPEC, AI_ADDRCONFIG, AI_NUMERICHOST, IPPROTO_TCP,
    SOCK_STREAM, SOCKADDR_IN, SOCKADDR_IN6, WSADATA, WSAStartup, freeaddrinfo, getaddrinfo,
    gethostname,
};

/// `SetupNetworking`, once and for the whole run. Whether Winsock can be used.
// Core: util/system.cpp:1192
fn winsock() -> bool {
    static STARTED: OnceLock<bool> = OnceLock::new();
    *STARTED.get_or_init(|| {
        let mut data = WSADATA::default();
        // SAFETY: `data` receives what Winsock says of itself.
        unsafe { WSAStartup(0x0202, &mut data) == 0 }
    })
}

/// The list that `getaddrinfo` gave, freed when dropped.
struct AddrInfo(*mut ADDRINFOA);

impl Drop for AddrInfo {
    fn drop(&mut self) {
        // SAFETY: the list that getaddrinfo returned, freed only here.
        unsafe { freeaddrinfo(self.0) };
    }
}

fn lookup(name: &CStr, flags: u32) -> Option<AddrInfo> {
    let hint = ADDRINFOA {
        ai_flags: flags as i32,
        ai_family: AF_UNSPEC.into(),
        ai_socktype: SOCK_STREAM,
        ai_protocol: IPPROTO_TCP,
        ..Default::default()
    };
    let mut list = std::ptr::null_mut();
    // SAFETY: `name` is NUL-terminated, `hint` is initialized, and `list` receives the list.
    let err = unsafe { getaddrinfo(name.as_ptr().cast(), std::ptr::null(), &hint, &mut list) };
    (err == 0).then_some(AddrInfo(list))
}

/// As on Unix.
// Core: netbase.cpp:44-95
pub fn get_addr_info(name: &str, allow_lookup: bool) -> Vec<(IpAddr, u32)> {
    CString::new(name).map_or(Vec::new(), |name| resolve(&name, allow_lookup))
}

/// `name` is in the system's code page.
fn resolve(name: &CStr, allow_lookup: bool) -> Vec<(IpAddr, u32)> {
    if !winsock() {
        return Vec::new();
    }
    let list = if allow_lookup {
        // AI_ADDRCONFIG can exclude loopback-only addresses.
        lookup(name, AI_ADDRCONFIG).or_else(|| lookup(name, 0))
    } else {
        lookup(name, AI_NUMERICHOST)
    };
    let Some(list) = list else {
        return Vec::new();
    };
    let mut out = Vec::new();
    let mut cur = list.0;
    while !cur.is_null() {
        // SAFETY: `cur` is a node of the list, which lives until `list` is dropped.
        let ai = unsafe { &*cur };
        if ai.ai_family == i32::from(AF_INET) {
            assert!(ai.ai_addrlen >= size_of::<SOCKADDR_IN>());
            // SAFETY: an AF_INET entry's address is a `SOCKADDR_IN` of the asserted length, and
            // every bit pattern is a valid `S_addr`.
            let ip = unsafe { (*ai.ai_addr.cast::<SOCKADDR_IN>()).sin_addr.S_un.S_addr };
            out.push((Ipv4Addr::from(ip.to_ne_bytes()).into(), 0));
        }
        if ai.ai_family == i32::from(AF_INET6) {
            assert!(ai.ai_addrlen >= size_of::<SOCKADDR_IN6>());
            // SAFETY: as above, for a `SOCKADDR_IN6`, its bytes and its scope id.
            let (ip, scope) = unsafe {
                let sin6 = &*ai.ai_addr.cast::<SOCKADDR_IN6>();
                (sin6.sin6_addr.u.Byte, sin6.Anonymous.sin6_scope_id)
            };
            out.push((Ipv6Addr::from(ip).into(), scope));
        }
        cur = ai.ai_next;
    }
    out
}

/// What `Discover` adds: the addresses of the computer's own name, each with that name.
// Core: net.cpp:3880-3891
pub fn interface_addrs() -> Vec<(String, IpAddr)> {
    let mut name = [0u8; 256];
    // SAFETY: `name` receives at most its length, with a NUL at the end.
    if !winsock() || unsafe { gethostname(name.as_mut_ptr(), name.len() as i32) } != 0 {
        return Vec::new();
    }
    let Ok(name) = CStr::from_bytes_until_nul(&name) else {
        return Vec::new();
    };
    let shown = name.to_string_lossy();
    resolve(name, true).into_iter().map(|(ip, _)| (shown.to_string(), ip)).collect()
}

/// The default IPv4 gateway for `-natpmp`: that of the best default route, if it has one.
pub fn default_gateway() -> Option<Ipv4Addr> {
    let mut route = MIB_IPFORWARDROW::default();
    // SAFETY: `route` receives the route, and every bit pattern is a valid type of one.
    let indirect = unsafe {
        GetBestRoute(0, 0, &mut route) == NO_ERROR
            && route.Anonymous1.ForwardType == MIB_IPROUTE_TYPE_INDIRECT
    };
    let gateway = Ipv4Addr::from(route.dwForwardNextHop.to_ne_bytes());
    (indirect && !gateway.is_unspecified()).then_some(gateway)
}
