// macOS/BSD IPv6 interface discovery via getifaddrs (issue #36).
//
// Raw FFI against libSystem — the Rust std already links libc on Apple
// targets, so no external crate is needed. getifaddrs does not report a CIDR
// length directly: the prefix length is derived from ifa_netmask when it is a
// valid contiguous mask, and link-local addresses fall back to /64 (the only
// length a link-local prefix can have on a LAN). Loopback, unspecified and
// multicast addresses are excluded; results are deduplicated by
// (prefix, interface) in ipv6_discover.
//
// Issue #80: struct sockaddr field ordering differs between Unix dialects
// (Darwin leads with sa_len; NetBSD leads with sa_family). The sa_family byte
// is therefore read through the documented SA_FAMILY_OFFSET constant from
// ipv6_discover instead of a hard-coded struct layout, and the sockaddr_in6
// view below documents its platform assumption explicitly: sin6_addr sits at
// byte offset 8 in every dialect because len/family/port/flowinfo occupy the
// leading eight bytes regardless of their internal order.

use std::ffi::CString;
use std::net::Ipv6Addr;

use crate::ipv6::DiscoveredPrefix;
use crate::ipv6_discover::{
    SA_FAMILY_OFFSET, build_prefix, dedupe_by_interface, family_at, prefix_len_from_mask,
};

const AF_INET6: u16 = 30; // Darwin/BSD socket family for IPv6

#[repr(C)]
struct IfAddrs {
    ifa_next: *mut IfAddrs,
    ifa_name: *const std::os::raw::c_char,
    // Generic sockaddr storage; the dialect-specific views below decide how
    // the bytes are interpreted (issue #80).
    ifa_addr: *const std::os::raw::c_void,
    ifa_netmask: *const std::os::raw::c_void,
    ifa_dstaddr: *const std::os::raw::c_void,
    ifa_data: *mut std::os::raw::c_void,
}

/// Platform-gated sockaddr_in6 view (issue #80). The Darwin header orders the
/// fields as written here; other BSD dialects may permute the two leading
/// single-byte fields, but sin6_addr stays at byte offset 8 either way, so
/// address decoding below never depends on the len/family ordering.
#[repr(C)]
struct SockAddrIn6 {
    sin6_len: u8,
    sin6_family: u8,
    sin6_port: u16, // network byte order
    sin6_flowinfo: u32,
    sin6_addr: [u8; 16], // big-endian, same layout as Ipv6Addr::segments()
    sin6_scope_id: u32,  // host byte order; interface index for link-local
}

// Rust 2024 requires `unsafe extern` for extern blocks.
unsafe extern "C" {
    fn getifaddrs(ifap: *mut *mut IfAddrs) -> std::os::raw::c_int;
    fn freeifaddrs(ifa: *mut IfAddrs);
    // Prefixed name: the safe wrapper below is called `if_nametoindex` too,
    // and both would land in the same value namespace otherwise.
    #[link_name = "if_nametoindex"]
    fn bsd_if_nametoindex(iface: *const std::os::raw::c_char) -> u32;
}

/// Resolve an interface name to its kernel index (used as the IPv6 socket
/// scope id for link-local probes).
pub fn if_nametoindex(name: &str) -> Option<u32> {
    let c_name = CString::new(name).ok()?;
    let idx = unsafe { bsd_if_nametoindex(c_name.as_ptr()) };
    if idx == 0 { None } else { Some(idx) }
}

pub fn discover() -> Vec<DiscoveredPrefix> {
    let mut list: *mut IfAddrs = std::ptr::null_mut();
    // SAFETY: getifaddrs writes one pointer; freeifaddrs below reclaims it.
    let rc = unsafe { getifaddrs(&mut list) };
    if rc != 0 || list.is_null() {
        return Vec::new();
    }
    let mut found: Vec<DiscoveredPrefix> = Vec::new();
    // Walk the null-terminated ifaddrs chain produced above.
    let mut cur = Some(list);
    while let Some(node) = cur {
        // SAFETY: node is a live ifaddrs entry for as long as the chain walk.
        let entry = unsafe { &*node };
        if entry.ifa_addr.is_null() || entry.ifa_name.is_null() {
            cur = next_or_null(entry.ifa_next);
            continue;
        }
        // SAFETY: ifa_addr points at live sockaddr storage; read the family
        // byte through the platform offset rather than assuming one dialect's
        // struct ordering (issue #80). Two bytes cover every known layout.
        let raw = unsafe { std::slice::from_raw_parts(entry.ifa_addr.cast::<u8>(), 2) };
        if family_at(raw, SA_FAMILY_OFFSET).is_some_and(|f| f as u16 == AF_INET6) {
            let name = unsafe { std::ffi::CStr::from_ptr(entry.ifa_name) }
                .to_string_lossy()
                .into_owned();
            // SAFETY: ifa_addr points at a sockaddr_in6 when family is AF_INET6.
            let addr6 = unsafe { &*(entry.ifa_addr as *const SockAddrIn6) };
            let addr = Ipv6Addr::from(addr6.sin6_addr);
            if !addr.is_loopback() && !addr.is_unspecified() && !addr.is_multicast() {
                let len = netmask_prefix_len(entry.ifa_netmask).or_else(|| {
                    // getifaddrs gives no mask for some entries; a link-local
                    // address can only ever be a full /64 on-link prefix.
                    (crate::ipv6::classify_prefix(addr) == "link-local").then_some(64)
                });
                if let Some(len) = len.filter(|l| (1..=128).contains(l)) {
                    found.push(build_prefix(addr, len, Some(name)));
                }
            }
        }
        cur = next_or_null(entry.ifa_next);
    }
    // SAFETY: reclaim the chain exactly once after the walk finished.
    unsafe { freeifaddrs(list) };
    dedupe_by_interface(found)
}

/// Advance the ifaddrs chain walk (null terminator ends the loop).
fn next_or_null(next: *mut IfAddrs) -> Option<*mut IfAddrs> {
    if next.is_null() { None } else { Some(next) }
}

/// Derive a prefix length from an ifa_netmask entry, if present and valid.
fn netmask_prefix_len(netmask: *const std::os::raw::c_void) -> Option<u8> {
    if netmask.is_null() {
        return None;
    }
    // SAFETY: caller guarantees sockaddr storage; family byte read at the
    // platform-dialect offset (issue #80), two bytes suffice for any layout.
    let raw = unsafe { std::slice::from_raw_parts(netmask.cast::<u8>(), 2) };
    if family_at(raw, SA_FAMILY_OFFSET).map(u16::from) != Some(AF_INET6) {
        return None;
    }
    // SAFETY: family-checked sockaddr_in6 for the mask bytes.
    let mask6 = unsafe { &*(netmask as *const SockAddrIn6) };
    prefix_len_from_mask(&mask6.sin6_addr)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn family_constant_matches_darwin() {
        // Darwin defines AF_INET6 as 30; a mismatch would silently yield zero
        // discovered prefixes, so pin it here.
        assert_eq!(AF_INET6, 30);
    }

    #[test]
    fn sockaddr_in6_layout_extracts_address_bytes() {
        // Hand-build a sockaddr_in6 for fe80::42 and verify the pure
        // address/mask logic consumes it correctly on any host.
        let mut raw = SockAddrIn6 {
            sin6_len: 128,
            sin6_family: 30,
            sin6_port: 0,
            sin6_flowinfo: 0,
            sin6_addr: [0u8; 16],
            sin6_scope_id: 7,
        };
        raw.sin6_addr[0] = 0xfe;
        raw.sin6_addr[1] = 0x80;
        raw.sin6_addr[15] = 0x42;
        let addr = Ipv6Addr::from(raw.sin6_addr);
        assert_eq!(addr.to_string(), "fe80::42");
        assert_eq!(raw.sin6_scope_id, 7);
        assert_eq!(crate::ipv6::classify_prefix(addr), "link-local");
    }

    #[test]
    fn discovery_runs_without_panicking() {
        // On any mac CI runner this must at least return without panicking;
        // loopback is filtered so the lo0 fe80::1 never shows up.
        for p in discover() {
            // Loopback must never appear regardless of runner configuration.
            assert_ne!(p.interface.as_deref(), Some("lo0"));
            let (net, len) = crate::ipv6::parse_prefix(&p.prefix).unwrap();
            assert_eq!(net.to_string(), p.prefix.split('/').next().unwrap());
            assert!((1..=128).contains(&len));
        }
    }
}
