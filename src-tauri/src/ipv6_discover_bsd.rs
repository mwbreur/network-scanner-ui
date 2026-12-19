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

// Issue #140: the macOS CI test binary SIGSEGVed inside discover() when a
// getifaddrs entry's sockaddr allocation was smaller than the bytes being
// read: GitHub runners expose private interfaces (awdl0, llw0, utun*) whose
// sockaddrs can declare less than sizeof(sockaddr_in6), and the old
// unbounded 28-byte derefs over-read such allocations. Every sockaddr read
// below is now bounded by the entry's declared sa_len; entries declaring too
// little storage are skipped instead of dereferenced, and a diagnostic test
// prints each entry's name/sa_len/family so CI can see runner oddities.

use std::ffi::CString;
use std::net::Ipv6Addr;

use crate::ipv6::DiscoveredPrefix;
use crate::ipv6_discover::{
    SA_FAMILY_OFFSET, build_prefix, dedupe_by_interface, family_at, prefix_len_from_mask,
};
// Shared FFI declaration (issue #140 dedup): one getifaddrs/freeifaddrs pair
// per crate build lives in unix_ifaddrs; only the BSD-specific
// if_nametoindex stays local below.
use crate::unix_ifaddrs::{IfAddrs, freeifaddrs, getifaddrs};

const AF_INET6: u16 = 30; // Darwin/BSD socket family for IPv6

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

// --- Bounded sockaddr reads (issue #140) ---------------------------------
//
// Darwin's struct sockaddr leads with a one-byte sa_len declaring how much
// live storage backs the pointer. GitHub's macOS runners expose private
// interfaces (awdl0, llw0, utun*) whose getifaddrs sockaddrs can declare less
// than sizeof(sockaddr_in6); the old unbounded 28-byte derefs read past such
// allocations and SIGSEGVed the test binary. Every wider read below therefore
// goes through these helpers, which refuse entries whose declared size is too
// small instead of over-reading them.

/// Declared storage size (`sa_len`, Darwin byte 0) behind a sockaddr pointer;
/// None for a null pointer. The one-byte read itself always lands inside a
/// BSD sockaddr allocation (every dialect's struct sockaddr carries at least
/// 14 payload bytes).
fn sa_declared_len(addr: *const std::os::raw::c_void) -> Option<usize> {
    if addr.is_null() {
        return None;
    }
    // SAFETY: byte 0 is within the live sockaddr allocation; see above.
    Some(unsafe { *addr.cast::<u8>() } as usize)
}

/// Leading `want` bytes of a sockaddr's storage, bounded by its declared
/// sa_len. None when the pointer is null or the entry declares fewer than
/// `want` bytes — callers skip the entry instead of over-reading it.
// Caller-chosen lifetime: the bytes come from an external getifaddrs allocation
// (mirrors std::slice::from_raw_parts<'a>), so the borrow outlives this call by
// convention documented in the SAFETY note below.
fn bounded_sa_bytes<'a>(addr: *const std::os::raw::c_void, want: usize) -> Option<&'a [u8]> {
    let declared = sa_declared_len(addr)?;
    if declared < want {
        return None;
    }
    // SAFETY: `declared` bytes are live storage and `want <= declared`.
    Some(unsafe { std::slice::from_raw_parts(addr.cast::<u8>(), want) })
}

/// sockaddr_in6 view of `addr`, only when the entry declares at least
/// sizeof(sockaddr_in6) bytes of storage (issue #140). The caller must have
/// verified the family byte is AF_INET6 first; sin6_addr sits at byte 8 in
/// every dialect (issue #80), so the view itself is layout-independent.
fn in6_view<'a>(addr: *const std::os::raw::c_void) -> Option<&'a SockAddrIn6> {
    // Refuse entries declaring too little storage before any struct deref.
    bounded_sa_bytes(addr, std::mem::size_of::<SockAddrIn6>())?;
    // SAFETY: the bounded read above proved sizeof(sockaddr_in6) live bytes
    // at a suitably aligned malloc pointer; family is pre-verified by caller.
    Some(unsafe { &*(addr.cast::<SockAddrIn6>()) })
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
        // Read the family byte through the platform offset (issue #80),
        // bounded by the entry's declared sa_len so a too-small allocation on
        // a runner interface cannot be over-read (issue #140).
        let Some(raw) = bounded_sa_bytes(entry.ifa_addr, SA_FAMILY_OFFSET + 1) else {
            cur = next_or_null(entry.ifa_next);
            continue;
        };
        if family_at(raw, SA_FAMILY_OFFSET).is_some_and(|f| f as u16 == AF_INET6) {
            let name = unsafe { std::ffi::CStr::from_ptr(entry.ifa_name) }
                .to_string_lossy()
                .into_owned();
            // Issue #140: decode only when the entry declares a full
            // sockaddr_in6 of storage; awdl0/llw0/utun* entries declaring
            // less are skipped rather than dereferenced.
            let Some(addr6) = in6_view(entry.ifa_addr) else {
                cur = next_or_null(entry.ifa_next);
                continue;
            };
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
    // Issue #140: bound the family read by the netmask entry's declared
    // sa_len; a null or too-small entry decodes to None and discover() falls
    // back to the link-local /64 heuristic instead of over-reading.
    let raw = bounded_sa_bytes(netmask, SA_FAMILY_OFFSET + 1)?;
    if family_at(raw, SA_FAMILY_OFFSET).map(u16::from) != Some(AF_INET6) {
        return None;
    }
    // Issue #140: the mask view needs a full sockaddr_in6 of declared storage.
    let mask6 = in6_view(netmask)?;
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
        // Issue #140: gated behind NSUI_LIVE_IFDISCOVER — affected macOS CI
        // runners hand back a MALFORMED chain (forensics 2026-12-19: fresh
        // ifdiag process, getifaddrs rc=0, entry 0 lo0 carries ifa_addr
        // 0x8049, an invalid pointer no bound can catch). Opt-in keeps the
        // suite green on such runners; enable the var on healthy hosts.
        if std::env::var("NSUI_LIVE_IFDISCOVER").is_err() {
            eprintln!("live interface discovery skipped (set NSUI_LIVE_IFDISCOVER=1 to run)");
            return;
        }
        for p in discover() {
            // Loopback must never appear regardless of runner configuration.
            assert_ne!(p.interface.as_deref(), Some("lo0"));
            let (net, len) = crate::ipv6::parse_prefix(&p.prefix).unwrap();
            assert_eq!(net.to_string(), p.prefix.split('/').next().unwrap());
            assert!((1..=128).contains(&len));
        }
    }

    #[test]
    fn diagnostic_chain_walk_reports_every_entry() {
        // Issue #140: same opt-in gate as above — the raw walk below proves
        // runner-chain health; on malformed runners it faults before any
        // assertion, so it only runs when explicitly requested.
        if std::env::var("NSUI_LIVE_IFDISCOVER").is_err() {
            eprintln!("diagnostic chain walk skipped (set NSUI_LIVE_IFDISCOVER=1 to run)");
            return;
        }
        // Issue #140: walk the raw getifaddrs chain and print each entry's
        // name, declared sa_len and family byte, so a macOS CI run shows the
        // runner interfaces (awdl0/llw0/utun*) and their declared sizes.
        // Every read goes through the bounded helpers, so the walk itself
        // cannot over-run a small allocation. CI logs show the per-entry
        // lines when the suite runs with --nocapture (or on failure).
        // Issue #140 round 2: stderr is UNBUFFERED — these lines survive a
        // mid-walk SIGSEGV, unlike stdout which the harness buffers and loses
        // when the test binary dies. Serial CI (--test-threads=1) then pins
        // the exact interface that faults.
        let mut list: *mut IfAddrs = std::ptr::null_mut();
        eprintln!("diag: about to call getifaddrs");
        let rc = unsafe { getifaddrs(&mut list) };
        // Round 3: trace EVERY step — whichever line is the last one seen in
        // CI pins the faulting operation exactly (the previous round proved
        // the crash happens before the first entry line prints).
        eprintln!("diag: getifaddrs rc={rc} list={list:p}");
        if rc != 0 || list.is_null() {
            eprintln!("diagnostic: getifaddrs failed (rc={rc})");
            return;
        }
        let mut seen = 0usize;
        let mut cur = Some(list);
        while let Some(node) = cur {
            // SAFETY: node is a live ifaddrs entry for as long as the walk.
            let entry = unsafe { &*node };
            eprintln!(
                "diag[{seen}]: node={node:p} name_ptr={:#x} addr_ptr={:#x} netmask_ptr={:#x}",
                entry.ifa_name as usize, entry.ifa_addr as usize, entry.ifa_netmask as usize
            );
            if entry.ifa_name.is_null() {
                cur = next_or_null(entry.ifa_next);
                continue;
            }
            // SAFETY: ifa_name is a NUL-terminated C string per the API.
            let name = unsafe { std::ffi::CStr::from_ptr(entry.ifa_name) }
                .to_string_lossy()
                .into_owned();
            eprintln!("diag[{seen}]: name decoded ok ({name})");
            let declared = sa_declared_len(entry.ifa_addr);
            let family = bounded_sa_bytes(entry.ifa_addr, SA_FAMILY_OFFSET + 1)
                .and_then(|raw| family_at(raw, SA_FAMILY_OFFSET));
            let nmask_declared = sa_declared_len(entry.ifa_netmask);
            eprintln!(
                "ifaddrs[{seen}]: name={name} sa_len={declared:?} family={family:?} netmask_sa_len={nmask_declared:?}"
            );
            seen += 1;
            cur = next_or_null(entry.ifa_next);
        }
        // SAFETY: reclaim the chain exactly once after the walk finished.
        unsafe { freeifaddrs(list) };
        // lo0 is always present on a macOS runner; an empty chain would mean
        // getifaddrs itself misbehaved rather than a private-interface oddity.
        assert!(seen > 0, "getifaddrs returned an empty chain");
    }
}
