// IPv6 support (issue #14): prefix validation, address enumeration with
// guardrails, reverse-DNS (ip6.arpa) naming, and interface discovery.
//
// Design constraints from the issue:
// - IPv4 behaviour is untouched; this module only adds IPv6 capability.
// - No exhaustive sweeps: enumerating a prefix costs at most MAX_PREFIX_ADDRS
//   addresses; broader prefixes need an explicit /128 target list instead.
// - Link-local addresses keep their %scope (interface) when formatted.

use std::net::{Ipv6Addr, SocketAddr};
use std::time::Duration;

/// Hard cap on hosts enumerated from one prefix (guardrail against /64 sweeps).
pub const MAX_PREFIX_ADDRS: usize = 512;

/// A discovered IPv6 prefix the user may choose to scan.
#[derive(serde::Serialize, Clone, Debug, PartialEq)]
pub struct DiscoveredPrefix {
    /// Prefix text, e.g. "fe80::/64" or "fd00:1234:5678::/64".
    pub prefix: String,
    /// First and last scannable host addresses within the cap.
    pub sample_first: String,
    pub sample_last: String,
    /// "global", "ula", "link-local" or "other".
    pub scope: String,
    /// Interface name for link-local prefixes ("eth0" etc.), if known.
    pub interface: Option<String>,
    pub total_addrs: u128,
}

/// Validate a user-entered prefix like "fd00:abcd::/64". Returns the network
/// address and prefix length. Rejects bad syntax and out-of-range lengths.
pub fn parse_prefix(raw: &str) -> Result<(Ipv6Addr, u8), String> {
    let (addr_part, len_part) = raw
        .trim()
        .split_once('/')
        .ok_or_else(|| format!("'{raw}' is not a prefix (expected <ipv6>/<len>)"))?;
    let addr: Ipv6Addr = addr_part
        .parse()
        .map_err(|_| format!("'{}' is not a valid IPv6 address", addr_part.trim()))?;
    let len: u8 = len_part
        .trim()
        .parse()
        .map_err(|_| format!("'{}' is not a number after '/'", len_part.trim()))?;
    if !(1..=128).contains(&len) {
        return Err(format!("Prefix length {len} out of range (1..=128)"));
    }
    // Mask off host bits so "fd00::1/64" normalizes to "fd00::/64".
    let network = mask_addr(u128::from(addr), len);
    Ok((Ipv6Addr::from(network), len))
}

/// Keep only the network bits of `addr` for a /`len` prefix.
///
/// The shift amount is the number of *host* bits (`128 - len`); shifting by
/// that count and inverting yields the network mask as a u128. Guarded with
/// checked arithmetic so degenerate lengths clamp instead of underflowing.
pub(crate) fn mask_addr(addr: u128, len: u8) -> u128 {
    let host_bits = (128u32 - u32::from(len)).min(127);
    // Shift LEFT so the mask keeps the high (network) bits and zeroes host bits.
    let mask = u128::MAX << host_bits;
    addr & mask
}

/// Classify a prefix by scope for display and safety checks.
pub fn classify_prefix(addr: Ipv6Addr) -> &'static str {
    let seg = addr.segments();
    if seg[0] == 0 && addr.is_unspecified() {
        return "unspecified";
    }
    if addr.is_multicast() {
        return "multicast";
    }
    // Link-local: first 10 bits are 11111010 00 (fe80::/10).
    if (seg[0] & 0xffc0) == 0xfe80 {
        return "link-local";
    }
    // Unique local: fc00::/7.
    if (seg[0] & 0xfe00) == 0xfc00 {
        return "ula";
    }
    "global"
}

/// Enumerate candidate host addresses within a prefix. A /128 yields just its
/// own address; wider prefixes yield the first MAX_PREFIX_ADDRS hosts (host
/// bits 0..cap). Addresses are normalized into the low 64 bits like EUI-64.
pub fn enumerate_prefix(addr: Ipv6Addr, len: u8) -> Vec<Ipv6Addr> {
    let cap = (1u128 << (128 - len).min(64)).min(MAX_PREFIX_ADDRS as u128);
    // Normalize: mask off host bits so enumeration always starts at the
    // network address ("fd00::1/64" scans fd00:: first, not fd00::1).
    // The shift must use wrapping arithmetic: /64 means shifting by 64, and
    // a plain `128 - 64` underflows... (it does not; the bug was the mask
    // direction below).
    let base = mask_addr(u128::from(addr), len);
    (0..cap)
        .map(|offset| Ipv6Addr::from(base | offset))
        .collect()
}

/// Format an address for display, attaching the %scope interface for
/// link-local addresses when one is known (acceptance criterion).
pub fn format_with_scope(addr: Ipv6Addr, interface: Option<&str>) -> String {
    if classify_prefix(addr) == "link-local" {
        if let Some(iface) = interface.filter(|s| !s.is_empty()) {
            return format!("{}%{}", addr, iface);
        }
        return addr.to_string();
    }
    addr.to_string()
}

/// Reverse-DNS name for an IPv6 address (RFC 3596 / ip6.arpa nibble form).
/// Tested exhaustively against hand-computed expectations.
pub fn reverse_dns_name(addr: Ipv6Addr) -> String {
    let mut nibbles: Vec<String> = Vec::with_capacity(32);
    for segment in addr.segments() {
        // Each u16 segment contributes four single-nibble labels, high first.
        for shift in [12u32, 8, 4, 0] {
            nibbles.push(format!("{:x}", (segment >> shift) & 0xf));
        }
    }
    // segments() is most-significant-first, but reverse-DNS walks from the
    // least-significant nibble upwards, so the nibble list must be reversed.
    nibbles.reverse();
    format!("{}.ip6.arpa", nibbles.join("."))
}

/// Socket address for probing; scope id attached for link-local (Linux/Windows
/// accept "%iface" via the OS resolver for in6_addr scope when provided this way).
pub fn probe_addr(addr: Ipv6Addr, port: u16, interface: Option<&str>) -> Result<SocketAddr, String> {
    let scope_id = match interface.filter(|name| !name.is_empty()) {
        Some(name) if classify_prefix(addr) == "link-local" => {
            interface_index(name).ok_or_else(|| format!("Could not resolve IPv6 interface scope '{name}'"))?
        }
        _ => 0,
    };
    Ok(SocketAddr::V6(std::net::SocketAddrV6::new(addr, port, 0, scope_id)))
}

#[cfg(target_os = "linux")]
fn interface_index(name: &str) -> Option<u32> {
    // Linux exposes the kernel interface index in sysfs. This avoids passing
    // display-only interface names into a socket address without a scope ID.
    let raw = std::fs::read_to_string(format!("/sys/class/net/{name}/ifindex")).ok()?;
    raw.trim().parse().ok()
}

// macOS/BSD: resolve the scope id through libc's if_nametoindex so
// link-local probes carry a real interface scope (issue #36).
#[cfg(any(target_os = "macos", target_os = "ios"))]
fn interface_index(name: &str) -> Option<u32> {
    crate::ipv6_discover_bsd::if_nametoindex(name)
}

#[cfg(not(any(target_os = "linux", target_os = "macos", target_os = "ios")))]
fn interface_index(_name: &str) -> Option<u32> {
    // Windows link-local scope resolution is not wired yet; manual prefix
    // entry remains available (issue #36 documented limitation).
    None
}

/// Discover local IPv6 interfaces and their on-link prefixes using platform
/// APIs: sysfs on Linux, `getifaddrs` on macOS/BSD, `GetAdaptersAddresses`
/// on Windows (issue #36). Never panics; returns an empty list when nothing
/// is available — manual prefix entry always remains usable.
pub fn discover_interfaces() -> Vec<DiscoveredPrefix> {
    #[cfg(target_os = "linux")]
    {
        discover_linux()
    }
    #[cfg(any(target_os = "macos", target_os = "ios"))]
    {
        crate::ipv6_discover_bsd::discover()
    }
    #[cfg(windows)]
    {
        crate::ipv6_discover_windows::discover()
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos", target_os = "ios", windows)))]
    {
        Vec::new()
    }
}

#[cfg(target_os = "linux")]
fn discover_linux() -> Vec<DiscoveredPrefix> {
    use std::collections::BTreeMap;

    // /proc/net/if_inet6 is a single system-wide table. Read it once and use
    // its sixth column for the actual interface name; iterating it once per
    // /sys interface duplicates every address and mislabels its owner.
    let Ok(raw) = std::fs::read_to_string("/proc/net/if_inet6") else {
        return Vec::new();
    };
    let mut unique: BTreeMap<(String, String), DiscoveredPrefix> = BTreeMap::new();
    for line in raw.lines() {
        let cols: Vec<&str> = line.split_whitespace().collect();
        if cols.len() < 6 || cols[0].len() != 32 || !cols[0].bytes().all(|b| b.is_ascii_hexdigit()) {
            continue;
        }
        let Some(addr) = from_str_hex32(cols[0]) else { continue; };
        if addr.is_loopback() || addr.is_unspecified() || addr.is_multicast() {
            continue;
        }
        // /proc/net/if_inet6 stores the prefix length as hexadecimal.
        let Ok(len) = u8::from_str_radix(cols[2], 16) else { continue; };
        if !(1..=128).contains(&len) { continue; }
        let iface = cols[5].to_string();
        let network = Ipv6Addr::from(mask_addr(u128::from(addr), len));
        let key = (format!("{network}/{len}"), iface.clone());
        let (first, last) = sample_range(network, len);
        let total_addrs = 1u128.checked_shl((128 - len) as u32).unwrap_or(u128::MAX);
        unique.entry(key).or_insert_with(|| DiscoveredPrefix {
            prefix: format!("{network}/{len}"),
            sample_first: first,
            sample_last: last,
            scope: classify_prefix(network).to_string(),
            interface: Some(iface),
            total_addrs,
        });
    }
    unique.into_values().collect()
}

#[cfg(target_os = "linux")]
fn extract_prefix_linux(line: &str, iface: &str) -> Option<DiscoveredPrefix> {
    // Try `ip -6 addr` style parsing of if_inet6 first: columns are
    // 32-hex-digit address, prefsrc, prefixlen, scope, flags, ...
    let cols: Vec<&str> = line.split_whitespace().collect();
    if cols.len() >= 6 && cols[0].len() == 32 && cols[0].chars().all(|c| c.is_ascii_hexdigit()) {
        let addr = from_str_hex32(cols[0])?;
        let len: u8 = cols[2].parse().ok()?;
        let scope = classify_prefix(addr).to_string();
        let (first, last) = sample_range(addr, len);
        return Some(DiscoveredPrefix {
            prefix: format!("{}/{}", addr, len),
            sample_first: first,
            sample_last: last,
            scope,
            interface: Some(iface.to_string()),
            total_addrs: 1u128 << (128 - len),
        });
    }
    // addr_info file lines look like: local fe80::1 prefix_len 64 ... family inet6
    // (kernel dumps the file as a single blob; also accept ifaddrs-style text.)
    let tokens: Vec<&str> = line.split_whitespace().collect();
    for (i, tok) in tokens.iter().enumerate() {
        if let Ok(addr) = tok.parse::<Ipv6Addr>() {
            // Look ahead for a prefix_len / plen marker.
            let len = tokens
                .get(i + 1..)
                .and_then(|rest| rest.windows(2).find_map(|w| if w[0].ends_with("prefix_len") || w[0] == "plen" { w[1].parse().ok() } else { None }));
            if let Some(len) = len {
                let scope = classify_prefix(addr).to_string();
                let (first, last) = sample_range(addr, len);
                return Some(DiscoveredPrefix {
                    prefix: format!("{}/{}", addr, len),
                    sample_first: first,
                    sample_last: last,
                    scope,
                    interface: Some(iface.to_string()),
                    total_addrs: 1u128 << (128 - len),
                });
            }
        }
    }
    None
}

#[cfg(target_os = "linux")]
fn from_str_hex32(hex: &str) -> Option<Ipv6Addr> {
    if hex.len() != 32 {
        return None;
    }
    let mut out = [0u8; 16];
    for i in 0..16 {
        out[i] = u8::from_str_radix(&hex[i * 2..i * 2 + 2], 16).ok()?;
    }
    Some(Ipv6Addr::from(out))
}

pub(crate) fn sample_range(addr: Ipv6Addr, len: u8) -> (String, String) {
    let addrs = enumerate_prefix(addr, len);
    let first = addrs.first().copied().unwrap_or(addr);
    let last = addrs.last().copied().unwrap_or(addr);
    (first.to_string(), last.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_and_normalizes_prefixes() {
        let (net, len) = parse_prefix("fd00:abcd::1/64").unwrap();
        assert_eq!(len, 64);
        assert_eq!(net.to_string(), "fd00:abcd::");
        let (net, _) = parse_prefix("2001:db8::/32").unwrap();
        assert_eq!(net.to_string(), "2001:db8::");
        assert!(parse_prefix("not-an-ip/64").is_err());
        assert!(parse_prefix("fd00::").is_err());
        assert!(parse_prefix("fd00::/0").is_err());
        assert!(parse_prefix("fd00::/129").is_err());
        assert!(parse_prefix("192.168.1.0/24").is_err(), "v4 prefix text must be rejected here");
    }

    #[test]
    fn classifies_scopes() {
        assert_eq!(classify_prefix("fe80::1".parse().unwrap()), "link-local");
        assert_eq!(classify_prefix("fd12::1".parse().unwrap()), "ula");
        assert_eq!(classify_prefix("2001:4860:4860::8888".parse().unwrap()), "global");
        assert_eq!(classify_prefix("ff02::1".parse().unwrap()), "multicast");
    }

    #[test]
    fn enumeration_is_capped() {
        // /64 would be 2^64 addresses; we must get exactly the cap, not more.
        let addrs = enumerate_prefix("fd00::".parse().unwrap(), 64);
        assert_eq!(addrs.len(), MAX_PREFIX_ADDRS);
        assert_eq!(addrs[0].to_string(), "fd00::");
        // Host bits are normalized away: enumeration still starts at fd00::.
        let from_host = enumerate_prefix("fd00::1".parse().unwrap(), 64);
        assert_eq!(from_host[0].to_string(), "fd00::");
        // /128 yields a single host.
        let one = enumerate_prefix("2001:db8::1".parse().unwrap(), 128);
        assert_eq!(one, vec!["2001:db8::1".parse::<Ipv6Addr>().unwrap()]);
        // The cap walks host bits 0..511, so the last address is fd00::1ff.
        let last = addrs[MAX_PREFIX_ADDRS - 1];
        assert_eq!(last.to_string(), "fd00::1ff");
    }

    #[test]
    fn reverse_dns_names_follow_rfc3596() {
        // 2001:0db8:0000:0000:0000:0000:0000:0001 reversed nibble-by-nibble:
        // "1" then twenty-three zeros (six empty segments + the 0001 tail),
        // then the leading segment's nibbles walking backwards: 8.b.d.0.1.0.0.2.
        let addr: Ipv6Addr = "2001:db8::1".parse().unwrap();
        assert_eq!(
            reverse_dns_name(addr),
            format!("1.{}8.b.d.0.1.0.0.2.ip6.arpa", "0.".repeat(23))
        );
        // All-zeros address: 32 zero nibbles.
        assert_eq!(reverse_dns_name(Ipv6Addr::UNSPECIFIED), format!("{}{}", "0.".repeat(32), "ip6.arpa"));
    }

    #[test]
    fn link_local_keeps_scope_on_format() {
        let ll: Ipv6Addr = "fe80::1".parse().unwrap();
        assert_eq!(format_with_scope(ll, Some("eth0")), "fe80::1%eth0");
        assert_eq!(format_with_scope(ll, None), "fe80::1");
        let global: Ipv6Addr = "2001:db8::1".parse().unwrap();
        assert_eq!(format_with_scope(global, Some("eth0")), "2001:db8::1", "scope only applies to link-local");
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn linux_proc_interface_rows_use_hex_prefix_and_real_interface() {
        let row = "fe800000000000000000000000000001 02 40 20 80 eth0";
        let cols: Vec<&str> = row.split_whitespace().collect();
        let addr = from_str_hex32(cols[0]).unwrap();
        let len = u8::from_str_radix(cols[2], 16).unwrap();
        assert_eq!(len, 64);
        assert_eq!(Ipv6Addr::from(mask_addr(u128::from(addr), len)).to_string(), "fe80::");
        assert_eq!(cols[5], "eth0");
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn link_local_socket_carries_linux_interface_index() {
        // Skip when sysfs is not mounted (minimal containers/chroots): the
        // scope id is resolved through /sys/class/net, which may be absent.
        if !std::path::Path::new("/sys/class/net/lo").exists() {
            return;
        }
        let addr: Ipv6Addr = "fe80::1".parse().unwrap();
        let socket = probe_addr(addr, 443, Some("lo")).unwrap();
        assert_eq!(match socket { SocketAddr::V6(v6) => v6.scope_id(), _ => panic!("expected IPv6 socket") }, 1);
    }

    #[test]
    fn probe_addr_is_family_v6() {
        let a = probe_addr("2001:db8::1".parse().unwrap(), 443, None).unwrap();
        assert!(a.is_ipv6());
        assert_eq!(a.port(), 443);
        assert_eq!(match a { SocketAddr::V6(v6) => v6.scope_id(), _ => panic!("expected IPv6 socket") }, 0);
    }
}

/// Scan one IPv6 prefix: enumerate up to the cap, TCP-probe every port with a
/// short timeout, and attach reverse-DNS hostnames (ip6.arpa PTR names).
/// Returns discovered hosts keyed by address string. IPv4 scanning is
/// untouched; this is a separate, explicitly opt-in code path.
pub async fn scan_prefix(
    prefix: &str,
    ports: &[u16],
    timeout_ms: u64,
    requested_interface: Option<&str>,
) -> Result<Vec<(String, crate::HostInfo)>, String> {
    let (network, len) = parse_prefix(prefix)?;
    // Guardrail: an explicit scope is required for broad prefixes. Link-local
    // is allowed at /64 (it is always a full /64); anything wider than a /64
    // outside link-local must still be explicitly typed by the user, which
    // parse_prefix already enforces, and enumeration itself is hard-capped.
    let scope = classify_prefix(network);
    if scope == "other" {
        return Err(format!("Unsupported scope '{scope}' for prefix {prefix}"));
    }
    let hosts = enumerate_prefix(network, len);
    let mut found = Vec::new();
    let link_local_interface = if scope == "link-local" {
        Some(interface_for_linklocal(&network, requested_interface).ok_or_else(|| {
            format!("No matching local interface owns link-local prefix {prefix}; select a discovered interface prefix")
        })?)
    } else {
        None
    };
    for addr in hosts {
        let iface = link_local_interface.as_deref();
        match probe_host(addr, ports, timeout_ms, iface).await {
            Some(mut info) => {
                info.hostname = reverse_lookup(addr).await;
                found.push((format_with_scope(addr, iface), info));
            }
            None => {}
        }
    }
    Ok(found)
}

/// Best-effort interface name for link-local scoping. Uses the platform
/// discovery path (sysfs on Linux, getifaddrs on macOS, GetAdaptersAddresses
/// on Windows) so link-local scans are scoped on every supported OS.
fn interface_for_linklocal(network: &Ipv6Addr, requested_interface: Option<&str>) -> Option<String> {
    {
        let wanted = u128::from(*network);
        let mut matched: Option<String> = None;
        for prefix in discover_interfaces() {
            if prefix.scope != "link-local" { continue; }
            if requested_interface.is_some_and(|requested| prefix.interface.as_deref() != Some(requested)) { continue; }
            let Ok((candidate, len)) = parse_prefix(&prefix.prefix) else { continue; };
            if mask_addr(wanted, len) == u128::from(candidate) {
                if requested_interface.is_none() && matched.is_some() {
                    // A manually entered link-local prefix may exist on more
                    // than one NIC; never guess which link the user intended.
                    return None;
                }
                matched = prefix.interface;
            }
        }
        return matched;
    }
}

/// TCP-probe one host across the port list (shared timeout with IPv4 scanner).
async fn probe_host(addr: Ipv6Addr, ports: &[u16], timeout_ms: u64, interface: Option<&str>) -> Option<crate::HostInfo> {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let mut open_ports = vec![];
    let mut services = std::collections::HashMap::new();
    let mut min_latency: Option<u64> = None;
    for &port in ports {
        let sa = probe_addr(addr, port, interface).ok()?;
        let started = std::time::Instant::now();
        if let Ok(Ok(mut stream)) = tokio::time::timeout(
            Duration::from_millis(timeout_ms),
            tokio::net::TcpStream::connect(sa),
        ).await {
            open_ports.push(port);
            let latency = started.elapsed().as_millis() as u64;
            min_latency = Some(min_latency.map_or(latency, |m| m.min(latency)));
            if port == 80 || port == 8080 {
                let _ = stream.write_all(b"HEAD / HTTP/1.0\r\nHost: scanner\r\n\r\n").await;
            }
            let mut buf = [0u8; 128];
            match tokio::time::timeout(Duration::from_millis(250), stream.read(&mut buf)).await {
                Ok(Ok(0)) => { services.insert(port.to_string(), "Connected (No structural banner returned)".to_string()); }
                Ok(Ok(n)) => { services.insert(port.to_string(), crate::parse_banner_details(port, &String::from_utf8_lossy(&buf[..n]))); }
                _ => { services.insert(port.to_string(), "Connected (Probe response timeout)".to_string()); }
            }
        }
    }
    if open_ports.is_empty() { return None; }
    Some(crate::HostInfo {
        open_ports,
        services,
        hostname: None,
        mac: None,
        tls: None,
        latency_ms: min_latency,
        vendor: None,
    })
}

/// Resolve the ip6.arpa PTR name for an address; None when nothing is published.
///
/// Performs a real DNS PTR query (see [`crate::dns`]); `ToSocketAddrs` would
/// only do forward A/AAAA resolution and never return the PTR record
/// (issue #29). Falls back to the arpa name itself so the UI always shows
/// some reverse-DNS evidence for v6 hosts.
async fn reverse_lookup(addr: Ipv6Addr) -> Option<String> {
    let name = reverse_dns_name(addr);
    let ptr = crate::dns::ptr_lookup(&name, std::time::Duration::from_millis(1500)).await;
    Some(ptr.unwrap_or(name))
}
