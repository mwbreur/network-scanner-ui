// Windows IPv6 interface discovery via GetAdaptersAddresses (issue #36).
//
// Queries AF_INET6 adapter addresses with GAA_FLAG_INCLUDE_PREFIX so each
// unicast address carries its on-link prefix length directly (no mask
// parsing needed). Retains the adapter FriendlyName for link-local scoping.
// Uses the standard two-call buffer dance: a first call reporting
// ERROR_BUFFER_OVERFLOW states the required size, then the real query runs.

use std::net::Ipv6Addr;

use windows_sys::Win32::Foundation::ERROR_BUFFER_OVERFLOW;
use windows_sys::Win32::NetworkManagement::IpHelper::{
    GAA_FLAG_INCLUDE_PREFIX, GAA_FLAG_SKIP_ANYCAST, GAA_FLAG_SKIP_DNS_SERVER,
    GAA_FLAG_SKIP_MULTICAST, GetAdaptersAddresses, IP_ADAPTER_ADDRESSES_LH,
};
use windows_sys::Win32::Networking::WinSock::AF_INET6;

use crate::ipv6::DiscoveredPrefix;
use crate::ipv6_discover::{build_prefix, dedupe_by_interface};

/// Read a NUL-terminated wide string (PWSTR) into an owned String.
fn wide_to_string(ptr: *const u16) -> String {
    if ptr.is_null() {
        return String::new();
    }
    // SAFETY: Windows guarantees FriendlyName is a NUL-terminated wide
    // string valid for the buffer's lifetime; the cap guards corrupt data.
    let mut len = 0usize;
    unsafe {
        while *ptr.add(len) != 0 {
            len += 1;
            if len > 1024 {
                break;
            }
        }
        String::from_utf16_lossy(std::slice::from_raw_parts(ptr, len))
    }
}

/// Interpret a SOCKADDR pointed at by SOCKET_ADDRESS.lpSockaddr. The
/// sockaddr layout is fixed: family (u16 LE), port (u16 BE), flowinfo
/// (u32 BE), 16 big-endian address bytes, scope id. Only AF_INET6 entries
/// are decoded as sockaddr_in6.
fn inet_family_and_v6(sockaddr: *const u8) -> Option<(u16, Ipv6Addr)> {
    if sockaddr.is_null() {
        return None;
    }
    // SAFETY: callers pass a live sockaddr of at least 24 bytes.
    let (family, addr) = unsafe {
        let family = u16::from_le_bytes([*sockaddr, *sockaddr.add(1)]);
        if family != AF_INET6 as u16 {
            return Some((family, Ipv6Addr::UNSPECIFIED));
        }
        // sin6_addr starts after len(1)+family(1)+port(2)+flowinfo(4) = 8.
        let mut addr = [0u8; 16];
        addr.copy_from_slice(std::slice::from_raw_parts(sockaddr.add(8), 16));
        (family, Ipv6Addr::from(addr))
    };
    Some((family, addr))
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

    let mut found: Vec<DiscoveredPrefix> = Vec::new();
    // SAFETY: buffer holds a valid adapter chain terminated by a null Next.
    let mut adapter = unsafe { &*(buffer.as_ptr() as *const IP_ADAPTER_ADDRESSES_LH) };
    loop {
        let name = wide_to_string(adapter.FriendlyName);
        let mut unicast = adapter.FirstUnicastAddress;
        while !unicast.is_null() {
            // SAFETY: each unicast link is valid until its Next is null.
            let entry = unsafe { &*unicast };
            if let Some((family, addr)) = inet_family_and_v6(entry.Address.lpSockaddr as *const u8)
            {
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
            unicast = entry.Next;
        }
        if adapter.Next.is_null() {
            break;
        }
        adapter = unsafe { &*adapter.Next };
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
        let (family, addr) = inet_family_and_v6(buf.as_ptr()).unwrap();
        assert_eq!(family, 23);
        assert_eq!(addr.to_string(), "fe80::42");
    }

    #[test]
    fn non_v6_family_is_reported_without_decoding() {
        let buf = fake_sockaddr(2, None); // AF_INET
        let (family, addr) = inet_family_and_v6(buf.as_ptr()).unwrap();
        assert_eq!(family, 2);
        assert_eq!(addr, Ipv6Addr::UNSPECIFIED);
    }

    #[test]
    fn null_sockaddr_is_skipped() {
        assert!(inet_family_and_v6(std::ptr::null()).is_none());
    }

    #[test]
    fn wide_string_conversion_handles_null_and_content() {
        assert_eq!(wide_to_string(std::ptr::null()), "");
        let wide: Vec<u16> = "Ethernet".encode_utf16().chain([0u16]).collect();
        assert_eq!(wide_to_string(wide.as_ptr()), "Ethernet");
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
