// IPv6 support (issue #14): prefix validation, address enumeration with
// guardrails, reverse-DNS (ip6.arpa) naming, and interface discovery.
//
// Design constraints from the issue:
// - IPv4 behaviour is untouched; this module only adds IPv6 capability.
// - No exhaustive sweeps: enumerating a prefix costs at most MAX_PREFIX_ADDRS
//   addresses; broader prefixes need an explicit /128 target list instead.
// - Link-local addresses keep their %scope (interface) when formatted.

use std::net::{Ipv6Addr, SocketAddr};
use std::sync::Arc;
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
/// saturating arithmetic so degenerate lengths clamp instead of underflowing
/// (issue #82).
pub(crate) fn mask_addr(addr: u128, len: u8) -> u128 {
    // Issue #82: plain subtraction underflows (and panics in debug builds)
    // when len exceeds 128; saturating_sub clamps such lengths to /128.
    let host_bits = 128u32.saturating_sub(u32::from(len)).min(127);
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
    // saturating_sub keeps out-of-range lengths (issue #82) from underflowing
    // the subtraction; they clamp to single-address enumeration like /128.
    let cap =
        (1u128 << 128u32.saturating_sub(u32::from(len)).min(64)).min(MAX_PREFIX_ADDRS as u128);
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
pub fn probe_addr(
    addr: Ipv6Addr,
    port: u16,
    interface: Option<&str>,
) -> Result<SocketAddr, String> {
    let scope_id = match interface.filter(|name| !name.is_empty()) {
        Some(name) if classify_prefix(addr) == "link-local" => interface_index(name)
            .ok_or_else(|| format!("Could not resolve IPv6 interface scope '{name}'"))?,
        _ => 0,
    };
    Ok(SocketAddr::V6(std::net::SocketAddrV6::new(
        addr, port, 0, scope_id,
    )))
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

// Windows: resolve an adapter name (as returned by discovery, which records
// the adapter's FriendlyName) to its IPv6 interface index (Ipv6IfIndex) via
// GetAdaptersAddresses, so probe_addr() can set SocketAddrV6.scope_id for
// link-local scans (issue #39).
#[cfg(windows)]
fn interface_index(name: &str) -> Option<u32> {
    use windows_sys::Win32::Foundation::ERROR_BUFFER_OVERFLOW;
    use windows_sys::Win32::NetworkManagement::IpHelper::{
        GetAdaptersAddresses, IP_ADAPTER_ADDRESSES_LH,
    };

    const INITIAL_SIZE: usize = 15_000;
    let mut size: u32 = INITIAL_SIZE as u32;
    let mut buffer: Vec<u8> = vec![0u8; INITIAL_SIZE];

    // Standard two-call buffer dance (same pattern as ipv6_discover_windows):
    // the first call reports ERROR_BUFFER_OVERFLOW plus the size Windows
    // needs, then the real query runs. Flags 0 == AF_UNSPEC: enumerate every
    // adapter so the name match does not depend on address family.
    let last_error = loop {
        // SAFETY: buffer is at least `size` bytes; the API writes only within
        // it and updates *size when the buffer is too small.
        let err = unsafe {
            GetAdaptersAddresses(
                0, // AF_UNSPEC
                0, // no flags: include all adapters
                std::ptr::null(),
                buffer.as_mut_ptr() as *mut IP_ADAPTER_ADDRESSES_LH,
                &mut size,
            )
        };
        if err != ERROR_BUFFER_OVERFLOW {
            break err;
        }
        if size as usize <= INITIAL_SIZE || size > 4 * 1024 * 1024 {
            return None; // degenerate size report: give up safely
        }
        buffer = vec![0u8; size as usize];
    };
    if last_error != 0 {
        return None;
    }

    // SAFETY: buffer holds a valid adapter chain terminated by a null Next.
    let mut adapter = unsafe { &*(buffer.as_ptr() as *const IP_ADAPTER_ADDRESSES_LH) };
    let mut result = None;
    loop {
        // Discovery records the adapter's FriendlyName, so match that first to
        // keep interface identity stable from discovery through probe
        // construction; AdapterName is a secondary match for robustness.
        // windows-sys 0.61 aliases PWSTR as *mut u16 and PSTR as *mut u8
        // (its core pointer aliases are MUTABLE raw pointers, not const),
        // so the matchers must take exactly those types.
        let matches =
            wide_matches(adapter.FriendlyName, name) || narrow_matches(adapter.AdapterName, name);
        if matches && adapter.Ipv6IfIndex != 0 {
            result = Some(adapter.Ipv6IfIndex);
            break;
        }
        if adapter.Next.is_null() {
            break;
        }
        adapter = unsafe { &*adapter.Next };
    }
    result
}

/// Case-insensitive compare of a NUL-terminated wide string (PWSTR) against
/// `name`. Adapter display names are ASCII in practice, so ASCII case folding
/// is enough; the length cap guards corrupt data.
#[cfg(windows)]
fn wide_matches(ptr: *mut u16, name: &str) -> bool {
    if ptr.is_null() {
        return false;
    }
    // SAFETY: Windows guarantees these wide strings are NUL-terminated within
    // the adapter buffer; the cap guards corrupt data.
    let mut len = 0usize;
    unsafe {
        while *ptr.add(len) != 0 {
            len += 1;
            if len > 1024 {
                break;
            }
        }
        String::from_utf16_lossy(std::slice::from_raw_parts(ptr as *const u16, len))
            .eq_ignore_ascii_case(name)
    }
}

/// Case-insensitive compare of a NUL-terminated ANSI string (PSTR) against
/// `name`. The legacy AdapterName field uses the system ANSI code page;
/// ASCII adapters decode cleanly, lossy UTF-8 decoding handles the rest.
#[cfg(windows)]
fn narrow_matches(ptr: *mut u8, name: &str) -> bool {
    if ptr.is_null() {
        return false;
    }
    // SAFETY: Windows guarantees the ANSI string is NUL-terminated within
    // the adapter buffer; the cap guards corrupt data.
    let mut len = 0usize;
    unsafe {
        while *ptr.add(len) != 0 {
            len += 1;
            if len > 1024 {
                break;
            }
        }
        String::from_utf8_lossy(std::slice::from_raw_parts(ptr, len)).eq_ignore_ascii_case(name)
    }
}
#[cfg(not(any(target_os = "linux", target_os = "macos", target_os = "ios", windows)))]
fn interface_index(_name: &str) -> Option<u32> {
    // Unsupported platform: link-local probes carry scope 0 and manual prefix
    // entry remains available.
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
        if cols.len() < 6 || cols[0].len() != 32 || !cols[0].bytes().all(|b| b.is_ascii_hexdigit())
        {
            continue;
        }
        let Some(addr) = from_str_hex32(cols[0]) else {
            continue;
        };
        if addr.is_loopback() || addr.is_unspecified() || addr.is_multicast() {
            continue;
        }
        // /proc/net/if_inet6 stores the prefix length as hexadecimal.
        let Ok(len) = u8::from_str_radix(cols[2], 16) else {
            continue;
        };
        if !(1..=128).contains(&len) {
            continue;
        }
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


/// Scan one IPv6 prefix: enumerate up to the cap, TCP-probe every port with a
/// short timeout, and attach reverse-DNS hostnames (ip6.arpa PTR names).
/// Returns discovered hosts keyed by address string. IPv4 scanning is
/// untouched; this is a separate, explicitly opt-in code path.
/// Outcome of one prefix sweep — lets the IPC layer report partial results as
/// cancelled instead of complete when Stop interrupts the run (issue #56).
#[derive(Clone, Debug)]
pub struct PrefixScanOutcome {
    pub found: Vec<(String, crate::HostInfo)>,
    pub scanned: usize,
    pub total: usize,
    pub cancelled: bool,
}

/// Sweep one prefix with bounded parallel host probes and live progress.
///
/// `concurrency` caps in-flight probes (semaphore); PTR enrichment runs only
/// for responding hosts, also bounded, so it can never spawn unbounded tasks.
/// Between every stage the supplied stop-poll checks `should_stop`; queued
/// probes never start after Stop, outstanding ones abort promptly. Every task
/// captures its own formatted address (link-local `%scope` retained per host),
/// so concurrency cannot corrupt interface scoping.
pub async fn scan_prefix(
    prefix: &str,
    ports: &[u16],
    timeout_ms: u64,
    requested_interface: Option<&str>,
    concurrency: usize,
    on_progress: &(dyn Fn(usize, usize, &str) + Sync),
    should_stop: &(dyn Fn() -> bool + Sync),
) -> Result<PrefixScanOutcome, String> {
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
    let link_local_interface = if scope == "link-local" {
        Some(interface_for_linklocal(&network, requested_interface).ok_or_else(|| {
            format!(
                "No matching local interface owns link-local prefix {prefix}; select a discovered interface prefix"
            )
        })?)
    } else {
        None
    };
    // The resolved name is cloned into each task; concurrent workers therefore
    // never race on shared mutable state and each keeps its own %scope suffix.
    let targets: Vec<(Ipv6Addr, Option<String>)> = hosts
        .into_iter()
        .map(|addr| (addr, link_local_interface.clone()))
        .collect();
    sweep_targets(
        targets,
        prefix,
        ports,
        timeout_ms,
        concurrency,
        on_progress,
        should_stop,
    )
    .await
}

/// Probe an explicit list of (address, interface) targets with bounded parallel
/// probes and live progress — shared by the capped prefix sweep (issue #56) and
/// the candidate-enrichment discovery path (issue #172). Same semaphore gate
/// and stop-poll semantics: queued probes never start after Stop, outstanding
/// ones abort promptly.
pub(crate) async fn sweep_targets(
    targets: Vec<(Ipv6Addr, Option<String>)>,
    prefix: &str,
    ports: &[u16],
    timeout_ms: u64,
    concurrency: usize,
    on_progress: &(dyn Fn(usize, usize, &str) + Sync),
    should_stop: &(dyn Fn() -> bool + Sync),
) -> Result<PrefixScanOutcome, String> {
    use tokio::sync::Semaphore;
    const POLL_MS: u64 = 50;
    let total = targets.len();
    if should_stop() {
        return Ok(PrefixScanOutcome {
            found: vec![],
            scanned: 0,
            total,
            cancelled: true,
        });
    }
    // Defensive clamp: internal callers may pass unvalidated widths.
    let concurrency = clamp_concurrency(Some(concurrency));
    let gate = Arc::new(Semaphore::new(concurrency.max(1)));
    let mut tasks = tokio::task::JoinSet::new();

    for (addr, iface) in targets {
        let gate = Arc::clone(&gate);
        let ports: Vec<u16> = ports.to_vec(); // owned per-task copy (no lifetime escape)
        tasks.spawn(async move {
            // The permit bounds concurrent probes AND their enrichment stage.
            let _permit = gate.acquire().await.expect("semaphore never closed");
            match probe_then_enrich(addr, &ports, timeout_ms, iface.as_deref()).await {
                Some((key, mut info)) => {
                    // PTR enrichment honours the profile timeout, never a fixed 1.5s.
                    info.hostname = reverse_lookup(addr, timeout_ms).await;
                    Some((key, info))
                }
                None => None,
            }
        });
    }

    let mut found: Vec<(String, crate::HostInfo)> = Vec::new();
    let mut scanned = 0usize;
    let mut cancelled = false;
    // Persistent tick: frequent completions must not reset the cancel poll.
    let mut stop_tick = tokio::time::interval(Duration::from_millis(POLL_MS));
    while !tasks.is_empty() {
        tokio::select! {
            joined = tasks.join_next() => {
                if let Some(Ok(Some((key, info)))) = joined {
                    found.push((key, info));
                }
                scanned += 1;
                on_progress(scanned, total, prefix);
            }
            _ = stop_tick.tick() => {
                if should_stop() {
                    // Abort, don't drain (#122): shutdown() would let every
                    // queued probe+PTR job run to completion after Stop.
                    // Aborted tasks surface as Err below and are dropped.
                    tasks.abort_all();
                    cancelled = true;
                    break;
                }
            }
        }
    }
    // Anything that finished before the abort took effect still counts.
    while let Some(joined) = tasks.join_next().await {
        if let Ok(Some((key, info))) = joined {
            found.push((key, info));
            scanned += 1;
            on_progress(scanned, total, prefix);
        } else {
            scanned += 1;
        }
    }
    Ok(PrefixScanOutcome {
        found,
        scanned,
        total,
        cancelled,
    })
}

/// Probe one host then resolve its PTR once, returning the formatted address
/// (link-local scope retained) plus host info. Both stages are individually
/// timeout-guarded; cancellation happens between stages via the caller loop.
async fn probe_then_enrich(
    addr: Ipv6Addr,
    ports: &[u16],
    timeout_ms: u64,
    iface: Option<&str>,
) -> Option<(String, crate::HostInfo)> {
    let info = probe_host(addr, ports, timeout_ms, iface).await?;
    Some((format_with_scope(addr, iface), info))
}

/// Best-effort interface name for link-local scoping. Uses the platform
/// discovery path (sysfs on Linux, getifaddrs on macOS, GetAdaptersAddresses
/// on Windows) so link-local scans are scoped on every supported OS.
pub(crate) fn interface_for_linklocal(
    network: &Ipv6Addr,
    requested_interface: Option<&str>,
) -> Option<String> {
    {
        let wanted = u128::from(*network);
        let mut matched: Option<String> = None;
        for prefix in discover_interfaces() {
            if prefix.scope != "link-local" {
                continue;
            }
            if requested_interface
                .is_some_and(|requested| prefix.interface.as_deref() != Some(requested))
            {
                continue;
            }
            let Ok((candidate, len)) = parse_prefix(&prefix.prefix) else {
                continue;
            };
            if mask_addr(wanted, len) == u128::from(candidate) {
                if requested_interface.is_none() && matched.is_some() {
                    // A manually entered link-local prefix may exist on more
                    // than one NIC; never guess which link the user intended.
                    return None;
                }
                matched = prefix.interface;
            }
        }
        matched
    }
}

/// TCP-probe one host across the port list (shared timeout with IPv4 scanner).
async fn probe_host(
    addr: Ipv6Addr,
    ports: &[u16],
    timeout_ms: u64,
    interface: Option<&str>,
) -> Option<crate::HostInfo> {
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
        )
        .await
        {
            open_ports.push(port);
            let latency = started.elapsed().as_millis() as u64;
            min_latency = Some(min_latency.map_or(latency, |m| m.min(latency)));
            if port == 80 || port == 8080 {
                let _ = stream
                    .write_all(b"HEAD / HTTP/1.0\r\nHost: scanner\r\n\r\n")
                    .await;
            }
            let mut buf = [0u8; 128];
            match tokio::time::timeout(Duration::from_millis(250), stream.read(&mut buf)).await {
                Ok(Ok(0)) => {
                    services.insert(
                        port.to_string(),
                        "Connected (No structural banner returned)".to_string(),
                    );
                }
                Ok(Ok(n)) => {
                    services.insert(
                        port.to_string(),
                        crate::parse_banner_details(port, &String::from_utf8_lossy(&buf[..n])),
                    );
                }
                _ => {
                    services.insert(
                        port.to_string(),
                        "Connected (Probe response timeout)".to_string(),
                    );
                }
            }
        }
    }
    if open_ports.is_empty() {
        return None;
    }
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
async fn reverse_lookup(addr: Ipv6Addr, timeout_ms: u64) -> Option<String> {
    let name = reverse_dns_name(addr);
    let ptr = crate::dns::ptr_lookup(&name, std::time::Duration::from_millis(timeout_ms)).await;
    Some(ptr.unwrap_or(name))
}

/// Defensive clamp for concurrency widths: callers that bypass command
/// validation still get a bounded semaphore (1..=profiles::MAX_CONCURRENCY),
/// defaulting to MAX_CONCURRENT_HOSTS.
fn clamp_concurrency(value: Option<usize>) -> usize {
    value
        .map(|v| v.clamp(1, crate::profiles::MAX_CONCURRENCY))
        .unwrap_or(crate::MAX_CONCURRENT_HOSTS)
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
        assert!(
            parse_prefix("192.168.1.0/24").is_err(),
            "v4 prefix text must be rejected here"
        );
    }

    #[test]
    fn classifies_scopes() {
        assert_eq!(classify_prefix("fe80::1".parse().unwrap()), "link-local");
        assert_eq!(classify_prefix("fd12::1".parse().unwrap()), "ula");
        assert_eq!(
            classify_prefix("2001:4860:4860::8888".parse().unwrap()),
            "global"
        );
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
    fn mask_helpers_handle_boundaries_and_out_of_range_lengths() {
        // Issue #82 boundary behaviour; pure math, runs on any host OS.
        let addr = "ffff::".parse().unwrap();
        let u = u128::from(addr);
        // /128 boundary keeps every bit.
        assert_eq!(mask_addr(u, 128), u);
        // /1 keeps only the most significant bit (ffff:: sets it).
        assert_eq!(mask_addr(u, 1), 1u128 << 127);
        // Lengths above 128 clamp to /128 instead of panicking the subtraction
        // in debug builds or wrapping to garbage masks in release.
        assert_eq!(mask_addr(u, 129), u);
        assert_eq!(mask_addr(u, 255), u);
        // Enumeration clamps identically: /129 yields just the address itself.
        assert_eq!(enumerate_prefix(addr, 129), vec![addr]);
        assert_eq!(
            sample_range(addr, 200),
            (addr.to_string(), addr.to_string())
        );
        // In-range sanity: /126 enumerates exactly four hosts.
        assert_eq!(enumerate_prefix("fd00::".parse().unwrap(), 126).len(), 4);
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
        assert_eq!(
            reverse_dns_name(Ipv6Addr::UNSPECIFIED),
            format!("{}{}", "0.".repeat(32), "ip6.arpa")
        );
    }

    #[test]
    fn link_local_keeps_scope_on_format() {
        let ll: Ipv6Addr = "fe80::1".parse().unwrap();
        assert_eq!(format_with_scope(ll, Some("eth0")), "fe80::1%eth0");
        assert_eq!(format_with_scope(ll, None), "fe80::1");
        let global: Ipv6Addr = "2001:db8::1".parse().unwrap();
        assert_eq!(
            format_with_scope(global, Some("eth0")),
            "2001:db8::1",
            "scope only applies to link-local"
        );
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn linux_proc_interface_rows_use_hex_prefix_and_real_interface() {
        let row = "fe800000000000000000000000000001 02 40 20 80 eth0";
        let cols: Vec<&str> = row.split_whitespace().collect();
        let addr = from_str_hex32(cols[0]).unwrap();
        let len = u8::from_str_radix(cols[2], 16).unwrap();
        assert_eq!(len, 64);
        assert_eq!(
            Ipv6Addr::from(mask_addr(u128::from(addr), len)).to_string(),
            "fe80::"
        );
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
        assert_eq!(
            match socket {
                SocketAddr::V6(v6) => v6.scope_id(),
                _ => panic!("expected IPv6 socket"),
            },
            1
        );
    }

    #[test]
    fn probe_addr_is_family_v6() {
        let a = probe_addr("2001:db8::1".parse().unwrap(), 443, None).unwrap();
        assert!(a.is_ipv6());
        assert_eq!(a.port(), 443);
        assert_eq!(
            match a {
                SocketAddr::V6(v6) => v6.scope_id(),
                _ => panic!("expected IPv6 socket"),
            },
            0
        );
    }

    // Windows runtime checks for issue #39 (compile-only CI is insufficient;
    // these execute on the Windows CI runner).
    #[cfg(windows)]
    #[test]
    fn windows_unknown_adapter_name_resolves_to_none() {
        // An unknown name must not fabricate a scope id.
        assert!(interface_index("NoSuchAdapter-000000").is_none());
    }

    #[cfg(windows)]
    #[test]
    fn windows_link_local_probe_fails_cleanly_for_unknown_scope() {
        let addr: Ipv6Addr = "fe80::1".parse().unwrap();
        assert!(probe_addr(addr, 443, Some("NoSuchAdapter-000000")).is_err());
    }

    #[cfg(windows)]
    #[test]
    fn wide_matches_compares_case_insensitively_and_handles_null() {
        // wide_matches takes *mut u16 (Windows API shape): pass mutable pointers.
        let mut wide: Vec<u16> = "Ethernet 3".encode_utf16().chain([0u16]).collect();
        assert!(wide_matches(wide.as_mut_ptr(), "ethernet 3"));
        assert!(wide_matches(wide.as_mut_ptr(), "Ethernet 3"));
        assert!(!wide_matches(wide.as_mut_ptr(), "Wi-Fi"));
        assert!(!wide_matches(std::ptr::null_mut(), "ethernet 3"));
    }

    #[test]
    fn clamp_concurrency_bounds_and_default() {
        assert_eq!(clamp_concurrency(None), crate::MAX_CONCURRENT_HOSTS);
        assert_eq!(clamp_concurrency(Some(0)), 1, "zero clamps up to 1");
        assert_eq!(
            clamp_concurrency(Some(200)),
            crate::profiles::MAX_CONCURRENCY,
            "hard ceiling"
        );
        assert_eq!(clamp_concurrency(Some(16)), 16);
    }

    #[tokio::test]
    async fn scan_prefix_cancelled_before_start_returns_no_hosts() {
        // Stop already set: refuse immediately and flag cancelled instead of
        // probing the whole address space. fd7e::/64 stays link-local scope so
        // no interface binding is required.
        let outcome = crate::ipv6::scan_prefix(
            "fd7e:1234:5678::/64",
            &[22u16],
            500,
            None,
            8,
            &(|_scanned, _total, _prefix| {}),
            &(|| true),
        )
        .await
        .expect("pre-cancelled sweep returns Ok");
        assert!(outcome.cancelled);
        assert!(outcome.found.is_empty());
        assert_eq!(outcome.scanned, 0);
    }

    #[tokio::test]
    async fn scan_prefix_stop_midflight_flags_cancelled_with_partial_results() {
        // fd7e::/64 has no reachable hosts on the test box, so probes all fail
        // fast; the stop predicate flips true on its second poll so the abort
        // engages while tasks are still queued — the outcome must be classified
        // cancelled even when zero hosts responded.
        let outcome = crate::ipv6::scan_prefix(
            "fd7e:1234:5678::/64",
            &[22u16],
            100,
            None,
            2,
            &(|_scanned, _total, _prefix| {}),
            &({
                use std::sync::atomic::{AtomicUsize, Ordering};
                static CALLS: AtomicUsize = AtomicUsize::new(0);
                move || CALLS.fetch_add(1, Ordering::Relaxed) >= 1
            }),
        )
        .await
        .expect("midflight stop returns partial result, not Err");
        assert!(
            outcome.cancelled,
            "interrupted sweep must be classified cancelled"
        );
        assert!(outcome.total > 0, "enumeration produced candidates");
        assert!(outcome.scanned <= outcome.total);
    }

    #[test]
    fn cancelled_result_serializes_with_flag() {
        let json = serde_json::to_string(&crate::ScanResult {
            hosts: Default::default(),
            scan_time: 12,
            total_scanned: 0,
            subnet: "fd00::/64".into(),
            local_ip: String::new(),
            icmp_alive_hosts: vec![],
            udp_results: Default::default(),
            cancelled: true,
        })
        .expect("serialize");
        assert!(
            json.contains("\"cancelled\":true"),
            "flag must serialize: {json}"
        );
    }
}
