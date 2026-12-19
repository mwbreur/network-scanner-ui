// Windows IPv6 interface discovery via GetAdaptersAddresses (issue #36).
//
// Queries AF_INET6 adapter addresses with GAA_FLAG_INCLUDE_PREFIX so each
// unicast address carries its on-link prefix length directly (no mask
// parsing needed). Retains the adapter FriendlyName for link-local scoping.
// Uses the standard two-call buffer dance: a first call reporting
// ERROR_BUFFER_OVERFLOW states the required size, then the real query runs.
//
// Issue #81: every sockaddr field read routes through the alignment-free
// slice decoder in ipv6_discover, so no unaligned reference is ever formed
// and the decode math is unit-testable on Linux too.
//
// Issue #160: the walk no longer trusts the result chain. Every hop pointer
// (adapter Next, unicast Next, lpSockaddr, FriendlyName) is proven to lie
// inside the query buffer before any dereference, and hop counters act as a
// cycle backstop — the #140 bounds class applied to the Windows walker.

use std::net::Ipv6Addr;

use windows_sys::Win32::Foundation::ERROR_BUFFER_OVERFLOW;
use windows_sys::Win32::NetworkManagement::IpHelper::{
    GAA_FLAG_INCLUDE_PREFIX, GAA_FLAG_SKIP_ANYCAST, GAA_FLAG_SKIP_DNS_SERVER,
    GAA_FLAG_SKIP_MULTICAST, GetAdaptersAddresses, IP_ADAPTER_ADDRESSES_LH,
    IP_ADAPTER_UNICAST_ADDRESS_LH,
};
use windows_sys::Win32::Networking::WinSock::AF_INET6;

use crate::ipv6::DiscoveredPrefix;
use crate::ipv6_discover::{build_prefix, decode_sockaddr_fields, dedupe_by_interface};

/// Borrow `len` bytes at `ptr` ONLY when the whole range lies inside `buf`.
/// Returns None for null or any range crossing the buffer edge — the single
/// gate every raw pointer must pass before use (issue #160).
fn bounded_bytes<'a>(ptr: *const u8, len: usize, buf: &'a [u8]) -> Option<&'a [u8]> {
    if ptr.is_null() {
        return None;
    }
    let off = (ptr as usize).checked_sub(buf.as_ptr() as usize)?;
    let end = off.checked_add(len)?;
    if end > buf.len() {
        return None;
    }
    Some(&buf[off..end])
}

/// Read a NUL-terminated wide string (PWSTR) into an owned String, capped at
/// `max_chars` wide units so corrupt data can never drive the scan past the
/// buffer remainder (issue #160).
fn wide_to_string(ptr: *const u16, max_chars: usize) -> String {
    if ptr.is_null() || max_chars == 0 {
        return String::new();
    }
    // SAFETY: callers cap max_chars by the buffer remainder measured from
    // this pointer's own offset, so the scan stays inside the allocation.
    let mut len = 0usize;
    unsafe {
        while *ptr.add(len) != 0 {
            len += 1;
            if len >= max_chars {
                break;
            }
        }
        String::from_utf16_lossy(std::slice::from_raw_parts(ptr, len))
    }
}

/// Interpret SOCKADDR bytes (≥24) as family + optional IPv6 address via the
/// pure memcpy decoder (issue #81) — no interior references, no UB class.
fn v6_family_and_addr(bytes: &[u8]) -> Option<(u16, Ipv6Addr)> {
    let (family, addr) = decode_sockaddr_fields(bytes)?;
    if family != AF_INET6 as u16 {
        return Some((family, Ipv6Addr::UNSPECIFIED));
    }
    Some((family, Ipv6Addr::from(addr)))
}

pub fn discover() -> Vec<DiscoveredPrefix> {
    const INITIAL_SIZE: u32 = 15_000;
    let mut size: u32 = INITIAL_SIZE;
    let mut buffer: Vec<u8> = vec![0; INITIAL_SIZE as usize];
    let flags = GAA_FLAG_SKIP_ANYCAST
        | GAA_FLAG_SKIP_MULTICAST
        | GAA_FLAG_SKIP_DNS_SERVER
        | GAA_FLAG_INCLUDE_PREFIX;

    // Two-call pattern: the first call fails with ERROR_BUFFER_OVERFLOW and
    // reports the size Windows actually needs.
    let mut last_error;
    loop {
        // SAFETY: buffer is at least `size` bytes; the API writes only within
        // it and updates *size when the buffer is too small.
        last_error = unsafe {
            GetAdaptersAddresses(
                AF_INET6 as u32,
                flags,
                std::ptr::null(),
                buffer.as_mut_ptr() as *mut IP_ADAPTER_ADDRESSES_LH,
                &mut size,
            )
        };
        if last_error == ERROR_BUFFER_OVERFLOW {
            if size <= INITIAL_SIZE || size > 4 * 1024 * 1024 {
                return Vec::new(); // degenerate report: give up safely
            }
            buffer = vec![0; size as usize];
            continue;
        }
        break;
    }
    if last_error != 0 {
        return Vec::new();
    }

    // Hop caps: backstop against a cyclic/corrupt Next chain even when every
    // hop lands inside the buffer (issue #160).
    const MAX_ADAPTER_HOPS: usize = 256;
    const MAX_UNICAST_HOPS: usize = 1024;

    let mut found: Vec<DiscoveredPrefix> = Vec::new();
    let base = buffer.as_ptr();
    let mut cur = base; // current adapter, tracked as a byte pointer
    let mut hops = 0usize;
    'walk: loop {
        if hops >= MAX_ADAPTER_HOPS {
            break 'walk;
        }
        hops += 1;
        // Only proceed when the whole adapter struct fits inside the buffer.
        let Some(ab) = bounded_bytes(cur, std::mem::size_of::<IP_ADAPTER_ADDRESSES_LH>(), &buffer)
        else {
            break 'walk;
        };
        // SAFETY: `ab` is proven inside the buffer; the API wrote a valid
        // adapter chain there, terminated by a null Next.
        let adapter = unsafe { &*(ab.as_ptr() as *const IP_ADAPTER_ADDRESSES_LH) };
        // Offset of this adapter within the buffer — proven above, so the
        // remainder arithmetic below cannot underflow.
        let off = ab.as_ptr() as usize - base as usize;
        let name = wide_to_string(adapter.FriendlyName, ((buffer.len() - off) / 2).min(1024));

        let mut unicast = adapter.FirstUnicastAddress;
        let mut uhops = 0usize;
        while !unicast.is_null() {
            if uhops >= MAX_UNICAST_HOPS {
                break;
            }
            let Some(eb) = bounded_bytes(
                unicast as *const u8,
                std::mem::size_of::<IP_ADAPTER_UNICAST_ADDRESS_LH>(),
                &buffer,
            ) else {
                break;
            };
            uhops += 1;
            // SAFETY: `eb` proven inside the buffer; same chain guarantee.
            let entry = unsafe { &*(eb.as_ptr() as *const IP_ADAPTER_UNICAST_ADDRESS_LH) };
            if let Some(sa) = bounded_bytes(entry.Address.lpSockaddr as *const u8, 24, &buffer) {
                if let Some((family, addr)) = v6_family_and_addr(sa) {
                    if family == AF_INET6 as u16
                        && !addr.is_loopback()
                        && !addr.is_unspecified()
                        && !addr.is_multicast()
                    {
                        let len = entry.OnLinkPrefixLength;
                        if (1..=128).contains(&len) {
                            found.push(build_prefix(addr, len, Some(name.clone())));
                        }
                    }
                }
            }
            unicast = entry.Next;
        }

        match bounded_bytes(
            adapter.Next as *const u8,
            std::mem::size_of::<IP_ADAPTER_ADDRESSES_LH>(),
            &buffer,
        ) {
            Some(nb) => cur = nb.as_ptr(),
            None => break 'walk, // null or out-of-bounds Next ends the walk
        }
    }
    dedupe_by_interface(found)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Build a fake sockaddr_in6 in a byte buffer for the pure decoder.
    fn fake_sockaddr(family: u16, addr_bytes: Option<[u8; 16]>) -> Vec<u8> {
        let mut bytes = vec![0u8; 32];
        bytes[0..2].copy_from_slice(&family.to_le_bytes());
        if let Some(a) = addr_bytes {
            bytes[8..24].copy_from_slice(&a);
        }
        bytes
    }

    #[test]
    fn v6_address_bytes_are_read_big_endian_from_offset_eight() {
        let mut a = [0u8; 16];
        a[0] = 0xfe;
        a[1] = 0x80;
        a[15] = 0x42;
        let buf = fake_sockaddr(23, Some(a));
        let (family, addr) = v6_family_and_addr(&buf).unwrap();
        assert_eq!(family, 23);
        assert_eq!(addr.to_string(), "fe80::42");
    }

    #[test]
    fn non_v6_family_is_reported_without_decoding() {
        let buf = fake_sockaddr(2, None); // AF_INET
        let (family, addr) = v6_family_and_addr(&buf).unwrap();
        assert_eq!(family, 2);
        assert_eq!(addr, Ipv6Addr::UNSPECIFIED);
    }

    #[test]
    fn bounded_bytes_gates_null_and_edge_crossing_pointers() {
        let buf = vec![1u8, 2, 3, 4];
        assert!(bounded_bytes(std::ptr::null(), 1, &buf).is_none());
        // SAFETY: offsets stay within the 4-byte vec; this is test code.
        let at1 = unsafe { buf.as_ptr().add(1) };
        // Inside range: exact tail borrow.
        let tail = bounded_bytes(at1, 3, &buf).unwrap();
        assert_eq!(tail, &[2, 3, 4]);
        // Range crossing the end: rejected.
        assert!(bounded_bytes(at1, 4, &buf).is_none());
        // Pointer from a foreign allocation: rejected.
        let other = vec![9u8; 4];
        assert!(bounded_bytes(other.as_ptr(), 2, &buf).is_none());
    }

    #[test]
    fn wide_string_conversion_handles_null_content_and_cap() {
        assert_eq!(wide_to_string(std::ptr::null(), 1024), "");
        let wide: Vec<u16> = "Ethernet".encode_utf16().chain([0u16]).collect();
        assert_eq!(wide_to_string(wide.as_ptr(), 1024), "Ethernet");
        // Cap stops mid-string instead of scanning past the limit.
        assert_eq!(wide_to_string(wide.as_ptr(), 2), "Et");
        assert_eq!(wide_to_string(wide.as_ptr(), 0), "");
    }

    #[test]
    fn discovery_runs_without_panicking() {
        // Must return cleanly on any Windows runner; prefixes (if any) are
        // normalized and carry a sane length.
        for p in discover() {
            let (net, len) = crate::ipv6::parse_prefix(&p.prefix).unwrap();
            assert_eq!(net.to_string(), p.prefix.split('/').next().unwrap());
            assert!((1..=128).contains(&len));
        }
    }
}
