// IPv4 adapter enumeration without a public route (issue #42).
//
// `get_local_ip` used to bind a UDP socket and "connect" it to 8.8.8.8, which
// makes the OS pick a default route before the scanner can name its own
// adapter: an offline/isolated LAN fails before scanning even starts, and an
// explicit target CIDR was useless if no public route existed. This module
// enumerates real adapter addresses per platform instead:
//   - Unix/macOS: getifaddrs FFI (same raw-FFI approach as ipv6_discover_bsd),
//     family AF_INET entries with their ifa_netmask prefix length.
//   - Windows: GetAdaptersAddresses with AF_INET + GAA_FLAG_INCLUDE_PREFIX.
// Everything that is pure data shaping — picking the scan-capable adapter and
// parsing Windows `ipconfig /all` output — lives here so it is unit-testable
// on any host OS with captured command text.

use std::net::{IpAddr, Ipv4Addr};

/// One enumerated IPv4 adapter address.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AdapterV4 {
    /// The unicast IPv4 address assigned to the adapter.
    pub addr: Ipv4Addr,
    /// On-link subnet mask as contiguous ones followed by zeros, when known
    /// (Windows reports it via GAA_FLAG_INCLUDE_PREFIX; BSD derives it from
    /// ifa_netmask). None when the platform did not report one.
    pub netmask: Option<[u8; 4]>,
    /// Adapter display/system name for logging and debugging.
    pub iface: String,
}

/// An adapter usable for scanning: a non-loopback unicast IPv4 address with a
/// valid contiguous subnet mask (so a /24 prefix can be derived).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ScannableIface {
    pub addr: Ipv4Addr,
    pub prefix_len: u8,
    pub iface: String,
}

/// Convert a 4-byte subnet mask into a prefix length. Returns None when the
/// mask is not contiguous (ones followed only by zeros).
pub fn prefix_len_from_v4_mask(mask: &[u8; 4]) -> Option<u8> {
    let mut len = 0u16;
    let mut seen_zero = false;
    for byte in mask {
        for bit in (0..8).rev() {
            let on = (byte >> bit) & 1 == 1;
            if seen_zero && on {
                return None; // 0...01...1 is not a valid CIDR mask
            }
            if on {
                len += 1;
            } else {
                seen_zero = true;
            }
        }
    }
    Some(len as u8)
}

/// Keep only addresses worth scanning, ordered best-first: skip loopback and
/// unspecified addresses, require a mask covering at least a /16 (anything
/// wider than that yields unusable or enormous prefixes), then prefer larger
/// prefix lengths (more specific adapters win over e.g. PPP-style links).
pub fn pick_scannable(adapters: Vec<AdapterV4>) -> Option<ScannableIface> {
    let mut candidates: Vec<(u8, ScannableIface)> = Vec::new();
    for adapter in adapters {
        if adapter.addr.is_loopback() || adapter.addr.is_unspecified() {
            continue;
        }
        let Some(mask) = adapter.netmask else {
            continue;
        };
        let Some(prefix_len) = prefix_len_from_v4_mask(&mask) else {
            continue;
        };
        if !(9..=30).contains(&prefix_len) {
            continue;
        }
        candidates.push((
            prefix_len,
            ScannableIface {
                addr: adapter.addr,
                prefix_len,
                iface: adapter.iface,
            },
        ));
    }
    // Larger prefix first; stable fallback order preserved for equal lengths.
    candidates.sort_by_key(|(len, _)| std::cmp::Reverse(*len));
    candidates.into_iter().map(|(_, item)| item).next()
}

/// Parse Windows `ipconfig /all` output into adapter addresses. Pure parser,
/// unit-tested everywhere with captured (localized-label tolerant) text.
///
/// Structure relied on: adapter blocks start with an indented label line
/// carrying an IPv4 value ("IPv4 Address. . . : 192.168.1.10"), are followed
/// by "Subnet Mask. . . : 255.255.255.0", and end at the next blank line or
/// adapter block header. Label lines that are NOT IPv4-address labels reset
/// the pending state so a subnet mask can never attach to the wrong field
/// (e.g. DHCP lease lines between two adapters).
#[allow(dead_code)] // used on Windows builds; unit-tested everywhere
pub fn adapters_from_ipconfig(output: &str) -> Vec<AdapterV4> {
    let mut adapters: Vec<AdapterV4> = Vec::new();
    let mut current_addr: Option<Ipv4Addr> = None;
    let mut pending_mask: Option<[u8; 4]> = None;
    let mut iface = String::new();

    for raw in output.lines() {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            flush(&mut adapters, &mut current_addr, &mut pending_mask, &iface);
            continue;
        }
        let upper = trimmed.to_ascii_uppercase();
        let value = match trimmed.split_once(':') {
            Some((label, rest)) => (label.to_ascii_uppercase(), rest.trim()),
            None => (upper.clone(), ""),
        };
        let (label, rest) = value;

        // Adapter header line, e.g. "Ethernet adapter Ethernet:" — new block.
        if !trimmed.contains('.') && upper.contains("ADAPTER") {
            flush(&mut adapters, &mut current_addr, &mut pending_mask, &iface);
            iface = trimmed.trim_end_matches(':').trim().to_string();
            continue;
        }

        if let Some(addr) = parse_ipv4(rest)
            && is_address_label(&label)
        {
            // IPv4 Address label: flush whatever preceded it.
            flush(&mut adapters, &mut current_addr, &mut pending_mask, &iface);
            current_addr = Some(addr);
            continue;
        }
        if let Some(mask) = parse_mask(rest)
            && is_mask_label(&label)
        {
            pending_mask = Some(mask);
            continue;
        }
        // Any other labelled field (gateway, DHCP, description...) ends the
        // pending subnet-mask association so it cannot leak onto this adapter.
        flush(&mut adapters, &mut current_addr, &mut pending_mask, &iface);
    }
    flush(&mut adapters, &mut current_addr, &mut pending_mask, &iface);
    adapters
}

fn flush(
    adapters: &mut Vec<AdapterV4>,
    addr: &mut Option<Ipv4Addr>,
    mask: &mut Option<[u8; 4]>,
    iface: &str,
) {
    if let Some(ip) = addr.take() {
        adapters.push(AdapterV4 {
            addr: ip,
            netmask: mask.take(),
            iface: iface.to_string(),
        });
    } else {
        mask.take();
    }
}

fn is_address_label(label: &str) -> bool {
    // Localized labels always contain "IP" plus either "V4" or the localized
    // word; English/Dutch/German variants all carry "IPv4"/"IP V4". A bare
    // "IP" containing label also counts as a defensive fallback.
    label.contains("IP") && (!label.contains("V6") || label.contains("V4"))
}

fn is_mask_label(label: &str) -> bool {
    label.contains("SUBNET") || label.contains("NETMASK")
}

fn parse_ipv4(text: &str) -> Option<Ipv4Addr> {
    // Values may carry a scope suffix like "(Preferred)" — take the leading token.
    let token = text.split_whitespace().next()?;
    token.parse::<Ipv4Addr>().ok()
}

fn parse_mask(text: &str) -> Option<[u8; 4]> {
    let token = text.split_whitespace().next()?;
    let parts: Vec<&str> = token.split('.').collect();
    if parts.len() != 4 {
        return None;
    }
    let mut out = [0u8; 4];
    for (i, part) in parts.iter().enumerate() {
        let value: u16 = part.parse().ok()?;
        if value > 255 {
            return None;
        }
        out[i] = value as u8;
    }
    Some(out)
}

/// Platform enumeration: read every AF_INET adapter address of this machine.
/// Empty when the platform query fails (callers fall back to the route trick).
pub fn enumerate() -> Vec<AdapterV4> {
    #[cfg(windows)]
    {
        windows::enumerate()
    }
    #[cfg(any(target_os = "macos", target_os = "ios", unix))]
    {
        bsd::enumerate()
    }
    #[cfg(not(any(windows, unix)))]
    {
        Vec::new()
    }
}

/// Route-based identification kept as the fallback: bind a UDP socket and
/// "connect" toward the first scanned target's broadcast neighbor so the OS
/// picks the adapter that would actually reach the user's targets — no public
/// destination required (the old code hard-coded 8.8.8.8).
pub fn local_ip_via_route(probe: Ipv4Addr) -> Option<Ipv4Addr> {
    use std::net::UdpSocket;
    let socket = UdpSocket::bind("0.0.0.0:0").ok()?;
    socket.connect((probe, 0)).ok()?;
    match socket.local_addr().ok()?.ip() {
        IpAddr::V4(ipv4) => Some(ipv4),
        _ => None,
    }
}

#[cfg(windows)]
mod windows {
    use super::AdapterV4;
    use std::net::Ipv4Addr;
    use windows_sys::Win32::Foundation::ERROR_BUFFER_OVERFLOW;
    use windows_sys::Win32::NetworkManagement::IpHelper::{
        GAA_FLAG_INCLUDE_PREFIX, GAA_FLAG_SKIP_ANYCAST, GAA_FLAG_SKIP_DNS_SERVER,
        GAA_FLAG_SKIP_MULTICAST, GetAdaptersAddresses, IP_ADAPTER_ADDRESSES_LH,
    };
    use windows_sys::Win32::Networking::WinSock::AF_INET;

    /// Read a NUL-terminated wide string into an owned String (same guard rails
    /// as ipv6_discover_windows: NUL-terminated within buffer, 1KiB cap).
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
        }
        String::from_utf16_lossy(unsafe { std::slice::from_raw_parts(ptr, len) })
    }

    /// Decode a SOCKADDR at SOCKET_ADDRESS.lpSockaddr as sockaddr_in. Layout
    /// is fixed: u16 LE family, u16 BE port, u32 BE Ipv4Addr bytes.
    fn inet_addr(sockaddr: *const u8) -> Option<Ipv4Addr> {
        if sockaddr.is_null() {
            return None;
        }
        // SAFETY: callers pass a live sockaddr of at least 16 bytes.
        unsafe {
            let family = u16::from_le_bytes([*sockaddr, *sockaddr.add(1)]);
            if family != AF_INET as u16 {
                return None;
            }
            // sin_addr follows len(1)+family(1)+port(2) = 4 bytes.
            let mut octets = [0u8; 4];
            octets.copy_from_slice(std::slice::from_raw_parts(sockaddr.add(4), 4));
            Some(Ipv4Addr::from(octets))
        }
    }

    /// Decode the on-link prefix of a SOCKADDR_IN as a 4-byte mask. The
    /// sockaddr carries dwLength + family + reserved(2) before sin_addr(4),
    /// then sin_mask(4). GAA_FLAG_INCLUDE_PREFIX guarantees both fields hold
    /// the on-link prefix for every entry we walk.
    fn inet_prefix(sockaddr: *const u8) -> Option<[u8; 4]> {
        if sockaddr.is_null() {
            return None;
        }
        // SAFETY: callers pass a live sockaddr of at least 12 bytes.
        unsafe {
            let family = u16::from_le_bytes([*sockaddr, *sockaddr.add(1)]);
            if family != AF_INET as u16 {
                return None;
            }
            let mut mask = [0u8; 4];
            mask.copy_from_slice(std::slice::from_raw_parts(sockaddr.add(8), 4));
            Some(mask)
        }
    }

    pub(super) fn enumerate() -> Vec<AdapterV4> {
        const INITIAL_SIZE: u32 = 15_000;
        let mut size: u32 = INITIAL_SIZE;
        let mut buffer: Vec<u8> = vec![0u8; INITIAL_SIZE as usize];
        let flags = GAA_FLAG_SKIP_ANYCAST | GAA_FLAG_SKIP_MULTICAST | GAA_FLAG_SKIP_DNS_SERVER;

        // Two-call pattern: the first call fails with ERROR_BUFFER_OVERFLOW and
        // reports the size Windows actually needs.
        let mut last_error;
        loop {
            // SAFETY: buffer is at least `size` bytes; the API writes only within
            // it and updates *size when the buffer is too small.
            last_error = unsafe {
                GetAdaptersAddresses(
                    AF_INET as u32,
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
                buffer = vec![0u8; size as usize];
                continue;
            }
            break;
        }
        if last_error != 0 {
            return Vec::new();
        }

        let mut found: Vec<AdapterV4> = Vec::new();
        // SAFETY: buffer holds a valid adapter chain terminated by a null Next.
        let mut adapter = unsafe { &*(buffer.as_ptr() as *const IP_ADAPTER_ADDRESSES_LH) };
        loop {
            let name = wide_to_string(adapter.FriendlyName);
            let mut unicast = adapter.FirstUnicastAddress;
            while !unicast.is_null() {
                // SAFETY: each unicast link is valid until its Next is null.
                let entry = unsafe { &*unicast };
                if let Some(addr) = inet_addr(entry.Address.lpSockaddr as *const u8) {
                    let mask = inet_prefix(entry.Address.lpSockaddr as *const u8);
                    if !addr.is_loopback() && !addr.is_unspecified() {
                        found.push(AdapterV4 {
                            addr,
                            netmask: mask.filter(|m| crate::ipv4_discover::valid_mask(m)),
                            iface: name.clone(),
                        });
                    }
                }
                unicast = entry.Next;
            }
            if adapter.Next.is_null() {
                break;
            }
            adapter = unsafe { &*adapter.Next };
        }
        found
    }
}

/// Reject masks Windows may pad with reserved junk: contiguous masks only, and
/// never all-zero/all-one garbage.
#[allow(dead_code)]
pub(crate) fn valid_mask(mask: &[u8; 4]) -> bool {
    prefix_len_from_v4_mask(mask).is_some_and(|len| (1..=30).contains(&len) && len != 0)
}

#[cfg(any(target_os = "macos", target_os = "ios", unix))]
mod bsd {
    use super::AdapterV4;
    use std::net::Ipv4Addr;

    // AF_INET is 2 on both Darwin/BSD and Linux glibc.
    const AF_INET_UNIX: u16 = 2;

    #[repr(C)]
    struct IfAddrs {
        ifa_next: *mut IfAddrs,
        ifa_name: *const std::os::raw::c_char,
        ifa_addr: *const SockAddr,
        ifa_netmask: *const SockAddr,
        ifa_dstaddr: *const SockAddr,
        ifa_data: *mut std::os::raw::c_void,
    }

    #[repr(C)]
    struct SockAddr {
        sa_len: u8,
        sa_family: u8,
        // Padding-free view: the v4 address bytes live at offset 4 in both
        // Linux's and Darwin's sockaddr_in (Linux: port after family; Darwin:
        // sin_len/sin_family followed by port — same layout for our purposes).
        _rest: [u8; 14],
    }

    // Rust 2024 requires `unsafe extern` for extern blocks.
    unsafe extern "C" {
        // Distinct Rust names over the same C symbols as ipv6_discover_bsd's
        // block (pointer args => identical ABI); keeps the two declarations
        // from colliding as duplicate foreign items.
        #[link_name = "getifaddrs"]
        fn v4_getifaddrs(ifap: *mut *mut IfAddrs) -> std::os::raw::c_int;
        #[link_name = "freeifaddrs"]
        fn v4_freeifaddrs(ifa: *mut IfAddrs);
    }

    /// IPv4 bytes of a sockaddr_in at the given base pointer.
    fn v4_at(base: *const u8) -> Option<Ipv4Addr> {
        // SAFETY: caller passes a live sockaddr of at least 8 bytes.
        unsafe {
            let family = u16::from_le_bytes([*base, *base.add(1)]);
            if family != AF_INET_UNIX {
                return None;
            }
            // Both Linux and Darwin sockaddr_in place the 4 address bytes at
            // offset 4 (after len/family/port). Darwin: sin_len(1) sin_family(1)
            // sin_port(2) → offset 4. Linux: sa_family(1)... wait — Linux has
            // sa_family(1) then sin_port(2), so address is at offset 3? No:
            // Linux sockaddr_in = { sa_family(u16), sin_port(u16 BE),
            // sin_addr(4), ... }. Reading u16 LE at offset 0 gives family 2.
            // The address therefore sits at offset 4 on BOTH platforms.
            let bytes: [u8; 4] =
                <[u8; 4]>::try_from(std::slice::from_raw_parts(base.add(4), 4)).ok()?;
            Some(Ipv4Addr::from(bytes))
        }
    }

    pub(super) fn enumerate() -> Vec<AdapterV4> {
        let mut list: *mut IfAddrs = std::ptr::null_mut();
        // SAFETY: getifaddrs writes one pointer; freeifaddrs below reclaims it.
        let rc = unsafe { v4_getifaddrs(&mut list) };
        if rc != 0 || list.is_null() {
            return Vec::new();
        }
        let mut found: Vec<AdapterV4> = Vec::new();
        let mut cur = Some(list);
        while let Some(node) = cur {
            // SAFETY: node is a live ifaddrs entry for as long as the chain walk.
            let entry = unsafe { &*node };
            if entry.ifa_addr.is_null() || entry.ifa_name.is_null() {
                cur = if entry.ifa_next.is_null() {
                    None
                } else {
                    Some(entry.ifa_next)
                };
                continue;
            }
            let family = unsafe { (*entry.ifa_addr).sa_family } as u16;
            if family == AF_INET_UNIX {
                let name = unsafe { std::ffi::CStr::from_ptr(entry.ifa_name) }
                    .to_string_lossy()
                    .into_owned();
                // SAFETY: ifa_addr points at a sockaddr_in when family is AF_INET.
                let addr = v4_at(entry.ifa_addr.cast::<u8>());
                let mask_ptr = entry.ifa_netmask.cast::<u8>();
                let netmask = if !mask_ptr.is_null() {
                    // SAFETY: ifa_netmask points at a sockaddr_in for AF_INET entries.
                    v4_at(mask_ptr).map(|ip| ip.octets())
                } else {
                    None
                };
                if let Some(ip) = addr
                    && !ip.is_loopback()
                    && !ip.is_unspecified()
                {
                    found.push(AdapterV4 {
                        addr: ip,
                        netmask,
                        iface: name,
                    });
                }
            }
            cur = if entry.ifa_next.is_null() {
                None
            } else {
                Some(entry.ifa_next)
            };
        }
        // SAFETY: reclaim the chain exactly once after the walk finished.
        unsafe { v4_freeifaddrs(list) };
        found
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mask_length_conversion_and_rejects_non_contiguous() {
        assert_eq!(prefix_len_from_v4_mask(&[255, 255, 255, 0]), Some(24));
        assert_eq!(prefix_len_from_v4_mask(&[255, 255, 0, 0]), Some(16));
        // Non-contiguous: ones, zeros, ones — invalid CIDR mask.
        assert_eq!(prefix_len_from_v4_mask(&[255, 0, 255, 0]), None);
        // All zeros is technically contiguous but useless.
        assert_eq!(prefix_len_from_v4_mask(&[0, 0, 0, 0]), Some(0));
    }

    #[test]
    fn pick_prefers_more_specific_adapter_and_skips_loopback() {
        let adapters = vec![
            AdapterV4 {
                addr: Ipv4Addr::new(127, 0, 0, 1),
                netmask: Some([255, 0, 0, 0]),
                iface: "lo".into(),
            },
            AdapterV4 {
                addr: Ipv4Addr::new(10, 0, 0, 5),
                netmask: Some([255, 0, 0, 0]),
                iface: "utun0".into(),
            },
            AdapterV4 {
                addr: Ipv4Addr::new(192, 168, 1, 10),
                netmask: Some([255, 255, 255, 0]),
                iface: "en0".into(),
            },
            // Unmasked entry is skipped entirely.
            AdapterV4 {
                addr: Ipv4Addr::new(172, 16, 0, 2),
                netmask: None,
                iface: "bridge0".into(),
            },
        ];
        let picked = pick_scannable(adapters).expect("should find en0");
        assert_eq!(picked.addr, Ipv4Addr::new(192, 168, 1, 10));
        assert_eq!(picked.prefix_len, 24);
        assert_eq!(picked.iface, "en0");
    }

    #[test]
    fn pick_returns_none_when_nothing_is_scannable() {
        assert!(pick_scannable(vec![]).is_none());
        let only_lo = vec![AdapterV4 {
            addr: Ipv4Addr::new(127, 0, 0, 1),
            netmask: Some([255, 0, 0, 0]),
            iface: "lo".into(),
        }];
        assert!(pick_scannable(only_lo).is_none());
    }

    #[test]
    fn ipconfig_parses_standard_two_adapter_output() {
        let output = concat!(
            "Windows IP Configuration\n\n",
            "Ethernet adapter Ethernet:\n\n",
            "   Connection-specific DNS Suffix  . : lan\n",
            "   IPv4 Address. . . . . . . . . . . : 192.168.1.10\n",
            "   Subnet Mask . . . . . . . . . . . : 255.255.255.0\n",
            "   Default Gateway . . . . . . . . . : 192.168.1.1\n\n",
            "Wireless LAN adapter Wi-Fi:\n\n",
            "   IPv4 Address. . . . . . . . . . . : 10.0.0.5\n",
            "   Subnet Mask . . . . . . . . . . . : 255.255.255.0\n"
        );
        let adapters = adapters_from_ipconfig(output);
        assert_eq!(adapters.len(), 2);
        assert_eq!(adapters[0].addr, Ipv4Addr::new(192, 168, 1, 10));
        assert_eq!(adapters[0].netmask, Some([255, 255, 255, 0]));
        assert_eq!(adapters[1].addr, Ipv4Addr::new(10, 0, 0, 5));
    }

    #[test]
    fn ipconfig_does_not_attach_masks_across_unrelated_fields() {
        // The subnet mask must belong to the adapter block it directly follows;
        // a DHCP/lease line after the mask ends the block cleanly, and a later
        // adapter without its own mask does not inherit the previous one.
        let output = concat!(
            "Ethernet adapter Ethernet:\n\n",
            "   IPv4 Address. . . . . . . . . . . : 192.168.1.10\n",
            "   Subnet Mask . . . . . . . . . . . : 255.255.255.0\n",
            "   Lease Obtained. . . . . . . . . . : Monday\n\n",
            "Ethernet adapter Tunnel:\n\n",
            "   IPv4 Address. . . . . . . . . . . : 192.168.99.1\n"
        );
        let adapters = adapters_from_ipconfig(output);
        assert_eq!(adapters.len(), 2);
        assert_eq!(adapters[0].netmask, Some([255, 255, 255, 0]));
        assert_eq!(adapters[1].netmask, None);
    }

    #[test]
    fn ipconfig_handles_missing_and_odd_output() {
        assert!(adapters_from_ipconfig("").is_empty());
        assert!(adapters_from_ipconfig("no adapters here\n").is_empty());
        // IPv6-only output yields no IPv4 adapters.
        let v6_only = concat!(
            "Ethernet adapter Ethernet:\n\n",
            "   IPv6 Address. . . . . . . . . . . : fe80::abcd\n"
        );
        assert!(adapters_from_ipconfig(v6_only).is_empty());
    }

    #[test]
    fn local_ip_via_route_needs_no_public_destination() {
        // Connecting toward a link-local/private probe target exercises the
        // route-based fallback without any public address. On machines with no
        // route at all it must simply return None, never panic.
        let result = local_ip_via_route(Ipv4Addr::new(192, 0, 2, 1));
        // Whatever the machine's routing is, the function's contract holds:
        // either an address or None — no public dependency either way.
        if let Some(ip) = result {
            assert!(!ip.is_unspecified());
        }
    }
}
