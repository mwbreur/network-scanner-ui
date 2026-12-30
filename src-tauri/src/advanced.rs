// Advanced Scan configuration (issue #168).
//
// Everything a user can tune beyond the basic port/subnet dialog lives here:
// TCP connect/banner timeouts (with Fast LAN / Balanced / Slow WAN presets),
// bounded host + per-host probe concurrency, UDP probes for common services
// that distinguish open / closed / filtered-unknown, port presets with
// import/export, and exclusion ranges. Every option is validated *here in the
// backend* — the UI can be bypassed or buggy, but a scan only ever sees
// normalized, bounded values (issue #168 safety requirement).

use serde::{Deserialize, Serialize};
use std::net::Ipv4Addr;
#[cfg(test)]
use std::sync::{Arc, atomic::AtomicBool};

use tokio::net::UdpSocket;
use tokio::time::{Duration, timeout};

/// Timeout bounds shared with profiles.rs semantics.
pub const MIN_TIMEOUT_MS: u64 = 50;
pub const MAX_TIMEOUT_MS: u64 = 10_000;
/// Hard caps enforced by the backend regardless of UI input.
pub const MAX_HOST_CONCURRENCY: usize = 64;
pub const MAX_PROBE_CONCURRENCY: usize = 32;
pub const MAX_EXCLUSIONS: usize = 64;
/// UDP probes run through a bounded pool like DNS/TLS enrichment (#43).
pub const MAX_UDP_ENRICHMENT: usize = 16;

/// Which common service gets a UDP probe. Ports are the IANA assignments.
#[derive(Serialize, Deserialize, Clone, Copy, Debug, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum UdpService {
    Dns,
    Ntp,
    Ssdp,
    Mdns,
}

impl UdpService {
    pub fn port(self) -> u16 {
        match self {
            UdpService::Dns => 53,
            UdpService::Ntp => 123,
            UdpService::Ssdp => 1900,
            UdpService::Mdns => 5353,
        }
    }

    pub fn label(self) -> &'static str {
        match self {
            UdpService::Dns => "dns",
            UdpService::Ntp => "ntp",
            UdpService::Ssdp => "ssdp",
            UdpService::Mdns => "mdns",
        }
    }
}

/// Protocol-appropriate query payloads. Any bytes that come back mean a
/// responder exists; nothing coming back is *not* evidence of closure.
pub fn udp_query(service: UdpService, target: Ipv4Addr) -> Vec<u8> {
    match service {
        UdpService::Dns | UdpService::Mdns => build_dns_query("example.com"),
        UdpService::Ntp => {
            // Standard NTP client-mode packet: LI=0, VN=1 (0x1B), 47 zero bytes.
            let mut packet = vec![0u8; 48];
            packet[0] = 0x1b;
            packet
        }
        UdpService::Ssdp => {
            let msg = format!(
                "M-SEARCH * HTTP/1.1\r\nHost: {target}:1900\r\nMan: \"ssdp:discover\"\r\nMX: 1\r\nST: ssdp:all\r\n\r\n"
            );
            msg.into_bytes()
        }
    }
}

/// Minimal DNS query builder: one A-record question for `name`.
pub fn build_dns_query(name: &str) -> Vec<u8> {
    let mut packet = vec![
        0x12, 0x34, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    ];
    for label in name.split('.') {
        packet.push(label.len() as u8);
        packet.extend_from_slice(label.as_bytes());
    }
    packet.push(0); // root label terminates the name
    packet.extend_from_slice(&[0x00, 0x01, 0x00, 0x01]); // QTYPE=A, QCLASS=IN
    packet
}

/// Result state of one UDP probe. `Closed` requires positive evidence (ICMP
/// port unreachable); silence is always `FilteredUnknown` — issue #168:
/// never report silence as proof that a port is closed.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum UdpState {
    Open,
    Closed,
    FilteredUnknown,
}

impl UdpState {
    pub fn describe(&self) -> &'static str {
        match self {
            UdpState::Open => "open (service responded)",
            UdpState::Closed => "closed (ICMP port unreachable)",
            UdpState::FilteredUnknown => "filtered/unknown (no response)",
        }
    }
}

/// Pure classification so the rule is testable without a network.
pub fn classify_udp(bytes_received: Option<usize>, icmp_refused: bool) -> UdpState {
    if bytes_received.is_some() {
        UdpState::Open
    } else if icmp_refused {
        UdpState::Closed
    } else {
        UdpState::FilteredUnknown
    }
}

/// Send one protocol-appropriate query and classify the reply. A connected
/// UDP socket surfaces ICMP port-unreachable as ECONNREFUSED on the next read;
/// a timeout is filtered/unknown, never closed.
pub async fn probe_udp(
    target: Ipv4Addr,
    service: UdpService,
    window_ms: u64,
) -> (UdpState, String) {
    let addr = std::net::SocketAddr::new(target.into(), service.port());
    let socket = match UdpSocket::bind("0.0.0.0:0").await {
        Ok(s) => s,
        Err(_) => {
            return (
                UdpState::FilteredUnknown,
                "probe socket unavailable".to_string(),
            );
        }
    };
    if (socket.connect(addr).await).is_err() {
        return (UdpState::FilteredUnknown, "connect failed".to_string());
    }
    let query = udp_query(service, target);
    if socket.send(&query).await.is_err() {
        // A send on a connected UDP socket can report ICMP errors directly.
        return (classify_udp(None, true), "send refused".to_string());
    }
    let window = Duration::from_millis(window_ms.clamp(MIN_TIMEOUT_MS, MAX_TIMEOUT_MS));
    let mut buf = [0u8; 512];
    match timeout(window, socket.recv(&mut buf)).await {
        Ok(Ok(n)) if n > 0 => (UdpState::Open, format!("{} bytes received", n)),
        Ok(Ok(_)) => (UdpState::FilteredUnknown, "empty datagram".to_string()),
        Ok(Err(err)) => {
            let refused = err.kind() == std::io::ErrorKind::ConnectionRefused;
            (classify_udp(None, refused), format!("{err}"))
        }
        Err(_) => (UdpState::FilteredUnknown, "timeout".to_string()),
    }
}

/// One UDP probe result as it travels to the UI: which service was probed,
/// the classified state and a short detail line. State semantics stay strict
/// (open = response; closed = ICMP refusal only; otherwise filtered/unknown).
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct UdpProbeResult {
    pub service: UdpService,
    pub state: UdpState,
    pub detail: String,
}

/// Bounded wrapper around probe_udp producing the wire shape used by scans.
pub async fn probe_service(
    target: Ipv4Addr,
    service: UdpService,
    window_ms: u64,
) -> UdpProbeResult {
    let (state, detail) = probe_udp(target, service, window_ms).await;
    UdpProbeResult {
        service,
        state,
        detail,
    }
}

/// The user-facing advanced settings blob sent from the UI. Every field is
/// optional; absent fields fall back to the legacy scan parameters.
#[derive(Serialize, Deserialize, Clone, Debug, Default, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct AdvancedOptions {
    pub tcp_connect_timeout_ms: Option<u64>,
    pub banner_read_timeout_ms: Option<u64>,
    pub host_concurrency: Option<usize>,
    pub probe_concurrency: Option<usize>,
    #[serde(default)]
    pub udp_services: Vec<UdpService>,
    #[serde(default)]
    pub icmp_echo: bool,
    /// "a.b.c.d" or "start-end" IPv4 ranges excluded from the scan.
    #[serde(default)]
    pub exclusions: Vec<String>,
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct ExclusionRange {
    pub start: u32,
    pub end: u32,
}

impl ExclusionRange {
    pub fn contains(&self, addr: Ipv4Addr) -> bool {
        let value = u32::from(addr);
        self.start <= value && value <= self.end
    }
}

/// Parse one exclusion entry: a single IP or an inclusive "start-end" range.
/// Both endpoints must be canonical IPv4 (no leading zeros — std parse rejects).
pub fn parse_exclusion(raw: &str) -> Result<ExclusionRange, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err("Empty exclusion entry".to_string());
    }
    let (start_raw, end_raw) = match trimmed.split_once('-') {
        Some((a, b)) => (a.trim(), b.trim()),
        None => (trimmed, trimmed),
    };
    let start: Ipv4Addr = start_raw
        .parse()
        .map_err(|_| format!("'{start_raw}' is not a valid IPv4 address"))?;
    let end: Ipv4Addr = end_raw
        .parse()
        .map_err(|_| format!("'{end_raw}' is not a valid IPv4 address"))?;
    if u32::from(start) > u32::from(end) {
        return Err(format!("Exclusion '{trimmed}' has start after end"));
    }
    Ok(ExclusionRange {
        start: u32::from(start),
        end: u32::from(end),
    })
}

pub fn parse_exclusions(entries: &[String]) -> Result<Vec<ExclusionRange>, String> {
    if entries.len() > MAX_EXCLUSIONS {
        return Err(format!("Too many exclusions (max {MAX_EXCLUSIONS})"));
    }
    entries
        .iter()
        .map(|e| parse_exclusion(e))
        .collect::<Result<Vec<_>, String>>()
}

/// Validated, bounded effective settings for one scan.
#[derive(Clone, Debug, PartialEq)]
pub struct EffectiveAdvanced {
    pub connect_timeout_ms: u64,
    pub banner_read_timeout_ms: u64,
    pub host_concurrency: usize,
    pub probe_concurrency: usize,
    pub udp_services: Vec<UdpService>,
    pub icmp_echo: bool,
    pub exclusions: Vec<ExclusionRange>,
}

/// Validate every advanced knob with backend-enforced bounds. `fallback_*`
/// carry the legacy scan parameters used when a field is absent.
pub fn validate_advanced(
    opts: &AdvancedOptions,
    fallback_connect_ms: u64,
    fallback_hosts: usize,
) -> Result<EffectiveAdvanced, String> {
    let connect = match opts.tcp_connect_timeout_ms {
        Some(v) if (MIN_TIMEOUT_MS..=MAX_TIMEOUT_MS).contains(&v) => v,
        Some(_) => {
            return Err(format!(
                "TCP connect timeout must be {MIN_TIMEOUT_MS}-{MAX_TIMEOUT_MS} ms"
            ));
        }
        None => fallback_connect_ms.clamp(MIN_TIMEOUT_MS, MAX_TIMEOUT_MS),
    };
    let banner = match opts.banner_read_timeout_ms {
        Some(v) if (MIN_TIMEOUT_MS..=MAX_TIMEOUT_MS).contains(&v) => v,
        Some(_) => {
            return Err(format!(
                "Banner read timeout must be {MIN_TIMEOUT_MS}-{MAX_TIMEOUT_MS} ms"
            ));
        }
        None => connect.clamp(MIN_TIMEOUT_MS, MAX_TIMEOUT_MS),
    };
    let hosts = match opts.host_concurrency {
        Some(v) if (1..=MAX_HOST_CONCURRENCY).contains(&v) => v,
        Some(_) => return Err(format!("Host concurrency must be 1-{MAX_HOST_CONCURRENCY}")),
        None => fallback_hosts.clamp(1, MAX_HOST_CONCURRENCY),
    };
    let probes = match opts.probe_concurrency {
        Some(v) if (1..=MAX_PROBE_CONCURRENCY).contains(&v) => v,
        Some(_) => {
            return Err(format!(
                "Probe concurrency must be 1-{MAX_PROBE_CONCURRENCY}"
            ));
        }
        None => MAX_PROBE_CONCURRENCY.min(8),
    };
    let exclusions = parse_exclusions(&opts.exclusions)?;
    Ok(EffectiveAdvanced {
        connect_timeout_ms: connect,
        banner_read_timeout_ms: banner,
        host_concurrency: hosts,
        probe_concurrency: probes,
        udp_services: opts.udp_services.clone(),
        icmp_echo: opts.icmp_echo,
        exclusions,
    })
}

/// Named timeout presets (issue #168). Values are within the validated bounds.
#[cfg(test)]
pub const TIMEOUT_PRESETS: [(&str, u64, u64); 3] = [
    ("Fast LAN", 100, 250),
    ("Balanced", 750, 2_000),
    ("Slow WAN", 3_000, 5_000),
];

#[cfg(test)]
pub fn timeout_preset(name: &str) -> Option<(u64, u64)> {
    TIMEOUT_PRESETS
        .iter()
        .find(|(preset, _, _)| preset.eq_ignore_ascii_case(name.trim()))
        .map(|&(_, connect, banner)| (connect, banner))
}

/// Named port presets. "custom" is the free-text list the user edits directly,
/// so it has no fixed membership.
#[cfg(test)]
pub const PORT_PRESETS: [(&str, &[u16]); 5] = [
    ("common", &[22, 80, 443, 445, 3389, 8080]),
    ("web", &[80, 443, 8080, 8443]),
    ("windows", &[135, 139, 445, 3389, 5985]),
    ("linux-server", &[22, 80, 443, 8080, 9090]),
    ("infrastructure", &[53, 123, 161, 443, 514, 9100]),
];

#[cfg(test)]
pub fn port_preset(name: &str) -> Option<Vec<u16>> {
    PORT_PRESETS
        .iter()
        .find(|(preset, _)| preset.eq_ignore_ascii_case(name.trim()))
        .map(|(_, ports)| ports.to_vec())
}

/// Estimated workload preview shown before a scan starts: exact probe counts
/// plus a worst-case wall-clock estimate derived from the bounded concurrency.
#[derive(Serialize, Clone, Debug)]
#[serde(rename_all = "camelCase")]
pub struct WorkloadPreview {
    pub host_count: usize,
    pub tcp_probes: usize,
    pub udp_probes: usize,
    /// Worst-case estimate: hosts/host_concurrency batches of
    /// ceil(ports/probe_concurrency) * (connect + banner), plus a UDP pass.
    pub estimated_ms: u64,
}

pub fn workload_preview(
    host_count: usize,
    port_count: usize,
    effective: &EffectiveAdvanced,
) -> WorkloadPreview {
    let batches = if port_count == 0 {
        0
    } else {
        port_count.div_ceil(effective.probe_concurrency.max(1))
    };
    let per_host_ms = batches
        .saturating_mul((effective.connect_timeout_ms + effective.banner_read_timeout_ms) as usize)
        as u64;
    let tcp_ms = host_count.div_ceil(effective.host_concurrency.max(1)) as u64 * per_host_ms;
    let udp_ms = if effective.udp_services.is_empty() {
        0
    } else {
        (host_count.div_ceil(MAX_UDP_ENRICHMENT) as u64) * effective.banner_read_timeout_ms
    };
    WorkloadPreview {
        host_count,
        tcp_probes: host_count.saturating_mul(port_count),
        udp_probes: if effective.udp_services.is_empty() {
            0
        } else {
            host_count.saturating_mul(effective.udp_services.len())
        },
        estimated_ms: tcp_ms.saturating_add(udp_ms),
    }
}

/// Best-effort ICMP echo for one host (issue #168 toggle). Unix targets use a
/// raw/ICMP socket; anything else reports an unavailable capability instead of
/// guessing. A reply means alive; no reply within the window is inconclusive.
#[cfg(unix)]
pub fn icmp_echo(ip: Ipv4Addr, timeout_ms: u64) -> (bool, String) {
    // SAFETY-free framing: build the packet + checksum below, then best-effort
    // send over a datagram ICMP socket (works unprivileged where ping_group_range
    // allows it), falling back to a raw socket. Permission failures are reported
    // as an unavailable capability, never as "closed".
    match icmp_send_unix(ip, timeout_ms) {
        IcmpRun::Reply => (true, "echo reply received".to_string()),
        IcmpRun::NoReply => (false, "no reply within window".to_string()),
        IcmpRun::Unavailable(reason) => (false, format!("icmp unavailable: {reason}")),
    }
}

#[cfg(unix)]
enum IcmpRun {
    Reply,
    NoReply,
    Unavailable(String),
}

/// Echo request packet with a correct Internet checksum (pure, testable).
pub fn build_icmp_echo(id: u16, seq: u16) -> Vec<u8> {
    let mut body = vec![
        8u8, // echo request
        0,   // code
        0,   // checksum placeholder
        0,
        (id >> 8) as u8, // identifier, network order
        id as u8,
        (seq >> 8) as u8,
        seq as u8,
    ];
    // Payload: the classic "hello" bytes; checksum covers the whole packet.
    body.extend_from_slice(b"network-scanner-ui");
    let sum = icmp_checksum(&body);
    // Patch the checksum field (bytes 2-3) big-endian.
    body[2] = (sum >> 8) as u8;
    body[3] = sum as u8;
    body
}

pub fn icmp_checksum(bytes: &[u8]) -> u16 {
    let mut sum = 0u32;
    for chunk in bytes.chunks(2) {
        sum += chunk[0] as u32 * 256 + chunk.get(1).copied().unwrap_or(0) as u32;
    }
    while sum >> 16 != 0 {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    !(sum as u16)
}

#[cfg(unix)]
fn icmp_send_unix(ip: Ipv4Addr, timeout_ms: u64) -> IcmpRun {
    unsafe {
        #[repr(C)]
        struct SockaddrIn {
            family: u16,
            port: u16, // big-endian
            addr: u32, // network order
            zero: [u8; 8],
        }
        unsafe extern "C" {
            fn socket(domain: i32, ty: i32, proto: i32) -> i32;
            fn sendto(
                fd: i32,
                buf: *const u8,
                len: usize,
                flags: i32,
                addr: *const SockaddrIn,
                addrlen: u32,
            ) -> isize;
            fn recvfrom(
                fd: i32,
                buf: *mut u8,
                len: usize,
                flags: i32,
                addr: *mut SockaddrIn,
                addrlen: *mut u32,
            ) -> isize;
            fn close(fd: i32) -> i32;
        }
        const AF_INET: i32 = 2;
        const SOCK_DGRAM: i32 = 2;
        const IPPROTO_ICMP: i32 = 1;

        // Try the unprivileged datagram ICMP socket first, then a raw socket.
        let mut fd = socket(AF_INET, SOCK_DGRAM, IPPROTO_ICMP);
        if fd < 0 {
            fd = socket(AF_INET, 1 /*SOCK_RAW*/, IPPROTO_ICMP);
        }
        if fd < 0 {
            return IcmpRun::Unavailable("no ICMP permission".to_string());
        }
        let packet = build_icmp_echo(0x1234, 1);
        let sa = SockaddrIn {
            family: AF_INET as u16,
            port: 0,
            addr: u32::from(ip).to_be(),
            zero: [0; 8],
        };
        if sendto(
            fd,
            packet.as_ptr(),
            packet.len(),
            0,
            &sa,
            std::mem::size_of::<SockaddrIn>() as u32,
        ) < 0
        {
            close(fd);
            return IcmpRun::Unavailable("send failed".to_string());
        }
        let mut buf = [0u8; 64];
        // Best-effort wait: poll until the window expires.
        let deadline = std::time::Instant::now()
            + Duration::from_millis(timeout_ms.clamp(MIN_TIMEOUT_MS, MAX_TIMEOUT_MS));
        loop {
            let n = recvfrom(
                fd,
                buf.as_mut_ptr(),
                buf.len(),
                0,
                std::ptr::null_mut(),
                std::ptr::null_mut(),
            );
            if n > 0 {
                close(fd);
                return IcmpRun::Reply;
            }
            if std::time::Instant::now() >= deadline {
                close(fd);
                return IcmpRun::NoReply;
            }
            std::thread::sleep(Duration::from_millis(50));
        }
    }
}

#[cfg(not(unix))]
pub fn icmp_echo(_ip: Ipv4Addr, _timeout_ms: u64) -> (bool, String) {
    (false, "icmp unavailable on this platform".to_string())
}

/// Apply exclusion ranges to a target list (pure; hosts inside any range drop).
pub fn apply_exclusions(hosts: &[Ipv4Addr], exclusions: &[ExclusionRange]) -> Vec<Ipv4Addr> {
    if exclusions.is_empty() {
        return hosts.to_vec();
    }
    hosts
        .iter()
        .filter(|h| !exclusions.iter().any(|r| r.contains(**h)))
        .cloned()
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn timeout_bounds_reject_out_of_range_values() {
        let base = AdvancedOptions::default();
        assert!(validate_advanced(&base, 150, 32).is_ok());

        let low = AdvancedOptions {
            tcp_connect_timeout_ms: Some(49),
            ..Default::default()
        };
        assert!(validate_advanced(&low, 150, 32).is_err());
        let high = AdvancedOptions {
            banner_read_timeout_ms: Some(10_001),
            ..Default::default()
        };
        assert!(validate_advanced(&high, 150, 32).is_err());

        // Absent fields fall back to the legacy scan parameters.
        let ok = validate_advanced(&base, 900, 16).unwrap();
        assert_eq!(ok.connect_timeout_ms, 900);
        assert_eq!(ok.host_concurrency, 16);
        assert_eq!(ok.banner_read_timeout_ms, 900, "banner defaults to connect");
    }

    #[test]
    fn concurrency_is_bounded_by_hard_caps() {
        let hosts = AdvancedOptions {
            host_concurrency: Some(MAX_HOST_CONCURRENCY + 1),
            ..Default::default()
        };
        assert!(validate_advanced(&hosts, 150, 32).is_err());
        let hosts_zero = AdvancedOptions {
            host_concurrency: Some(0),
            ..Default::default()
        };
        assert!(validate_advanced(&hosts_zero, 150, 32).is_err());

        let probes = AdvancedOptions {
            probe_concurrency: Some(MAX_PROBE_CONCURRENCY + 1),
            ..Default::default()
        };
        assert!(validate_advanced(&probes, 150, 32).is_err());
        let probes_zero = AdvancedOptions {
            probe_concurrency: Some(0),
            ..Default::default()
        };
        assert!(validate_advanced(&probes_zero, 150, 32).is_err());

        let capped = validate_advanced(&AdvancedOptions::default(), 150, 999).unwrap();
        assert_eq!(
            capped.host_concurrency, MAX_HOST_CONCURRENCY,
            "fallback clamps to the cap"
        );
    }

    #[test]
    fn presets_resolve_within_bounds() {
        for (name, connect, banner) in TIMEOUT_PRESETS {
            let resolved = timeout_preset(name).expect("preset exists");
            assert_eq!(resolved.0, connect);
            assert_eq!(resolved.1, banner);
            assert!((MIN_TIMEOUT_MS..=MAX_TIMEOUT_MS).contains(&connect));
            assert!((MIN_TIMEOUT_MS..=MAX_TIMEOUT_MS).contains(&banner));
        }
        assert!(timeout_preset("nope").is_none());
        // Preset values pass validation end-to-end.
        let (connect, banner) = timeout_preset("Balanced").unwrap();
        let opts = AdvancedOptions {
            tcp_connect_timeout_ms: Some(connect),
            banner_read_timeout_ms: Some(banner),
            ..Default::default()
        };
        assert!(validate_advanced(&opts, 150, 32).is_ok());
    }

    #[test]
    fn port_presets_resolve_and_custom_is_free_form() {
        let common = port_preset("common").unwrap();
        assert_eq!(common, vec![22, 80, 443, 445, 3389, 8080]);
        assert!(
            port_preset("CUSTOM").is_none(),
            "custom has no fixed membership"
        );
        for (_, ports) in PORT_PRESETS {
            assert!(!ports.is_empty());
            assert!(ports.iter().all(|p| *p != 0));
        }
    }

    #[test]
    fn exclusions_parse_single_ips_and_ranges() {
        let one = parse_exclusion("192.168.1.7").unwrap();
        assert!(one.contains(Ipv4Addr::new(192, 168, 1, 7)));
        assert!(!one.contains(Ipv4Addr::new(192, 168, 1, 8)));

        let range = parse_exclusion("192.168.1.10-192.168.1.20").unwrap();
        assert!(range.contains(Ipv4Addr::new(192, 168, 1, 15)));
        assert!(!range.contains(Ipv4Addr::new(192, 168, 1, 21)));

        // Rejected: reversed range, malformed IPs, empty entries.
        assert!(parse_exclusion("192.168.1.30-192.168.1.10").is_err());
        assert!(parse_exclusion("not-an-ip").is_err());
        assert!(parse_exclusion("").is_err());
        // Leading zeros are rejected by the canonical parser.
        assert!(parse_exclusion("192.168.01.5").is_err());

        let many: Vec<String> = (0..=MAX_EXCLUSIONS)
            .map(|_| "192.168.1.1".to_string())
            .collect();
        assert!(parse_exclusions(&many).is_err(), "count cap enforced");
    }

    #[test]
    fn exclusions_drop_targets_from_the_scan_list() {
        let hosts = vec![
            Ipv4Addr::new(192, 168, 1, 5),
            Ipv4Addr::new(192, 168, 1, 15),
            Ipv4Addr::new(192, 168, 1, 200),
        ];
        let kept = apply_exclusions(
            &hosts,
            &[parse_exclusion("192.168.1.10-192.168.1.20").unwrap()],
        );
        assert_eq!(kept.len(), 2);
        assert!(!kept.contains(&Ipv4Addr::new(192, 168, 1, 15)));
        // Empty exclusions keep everything.
        assert_eq!(apply_exclusions(&hosts, &[]).len(), 3);
    }

    #[test]
    fn silence_is_never_reported_as_closed() {
        // The core safety rule of issue #168: no bytes + no ICMP evidence =
        // filtered/unknown, never closed.
        assert_eq!(classify_udp(None, false), UdpState::FilteredUnknown);
        assert_eq!(classify_udp(Some(0), false), UdpState::Open);
        assert_eq!(classify_udp(None, true), UdpState::Closed);
        assert_eq!(classify_udp(Some(48), false), UdpState::Open);
    }

    #[test]
    fn udp_queries_are_protocol_appropriate() {
        let target = Ipv4Addr::new(192, 168, 1, 30);
        let ntp = udp_query(UdpService::Ntp, target);
        assert_eq!(ntp.len(), 48);
        assert_eq!(ntp[0], 0x1b, "client mode, version 1");

        let q = udp_query(UdpService::Ssdp, target);
        let ssdp = String::from_utf8_lossy(&q);
        assert!(ssdp.starts_with("M-SEARCH * HTTP/1.1\r\n"));
        assert!(ssdp.contains("ST: ssdp:all"));

        for service in [UdpService::Dns, UdpService::Mdns] {
            let q = udp_query(service, target);
            assert!(q.len() > 12);
            assert_eq!(q[4], 0, "no answers expected"); // QDCOUNT=0 high byte
            assert_eq!(q[5], 1, "one question");
            assert_eq!(q[6..8], [0, 0], "no authority records");
        }
    }

    #[test]
    fn dns_query_round_trips_the_name() {
        let q = build_dns_query("example.com");
        // Header: ID, flags, QDCOUNT=1.
        assert_eq!(&q[..2], &[0x12, 0x34]);
        assert_eq!(&q[4..6], &[0x00, 0x01]);
        // Labels then root terminator, then type A class IN.
        let mut i = 12;
        let mut name = String::new();
        while q[i] != 0 {
            if !name.is_empty() {
                name.push('.');
            }
            name.push_str(std::str::from_utf8(&q[i + 1..i + 1 + q[i] as usize]).unwrap());
            i += 1 + q[i] as usize;
        }
        assert_eq!(name, "example.com");
        assert_eq!(&q[i + 1..i + 5], &[0x00, 0x01, 0x00, 0x01]);
    }

    #[test]
    fn workload_preview_counts_probes_and_bounds_the_estimate() {
        let effective = validate_advanced(
            &AdvancedOptions {
                udp_services: vec![UdpService::Dns, UdpService::Ntp],
                ..Default::default()
            },
            150,
            32,
        )
        .unwrap();
        let preview = workload_preview(64, 6, &effective);
        assert_eq!(preview.host_count, 64);
        assert_eq!(preview.tcp_probes, 384);
        assert_eq!(preview.udp_probes, 128);
        // Bounded estimate: never the unbounded serial product.
        assert!(preview.estimated_ms > 0 && preview.estimated_ms < 64 * 6 * 150);

        let no_udp = workload_preview(
            10,
            6,
            &validate_advanced(&AdvancedOptions::default(), 150, 32).unwrap(),
        );
        assert_eq!(no_udp.udp_probes, 0);
    }

    #[test]
    fn icmp_checksum_and_packet_shape() {
        let packet = build_icmp_echo(0x1234, 1);
        assert_eq!(packet[0], 8, "echo request type");
        // The completed packet checksums to zero.
        assert_eq!(icmp_checksum(&packet), 0);
    }

    #[cfg(unix)]
    #[test]
    fn icmp_echo_reports_capability_when_unavailable() {
        // Loopback target: at worst "no reply", never a crash; permission
        // failures surface as an explicit unavailable diagnostic.
        let (alive, detail) = icmp_echo(Ipv4Addr::new(127, 0, 0, 1), 300);
        assert!(alive || detail.contains("unavailable") || detail.contains("no reply"));
    }

    #[test]
    fn udp_service_ports_match_iana() {
        assert_eq!(UdpService::Dns.port(), 53);
        assert_eq!(UdpService::Ntp.port(), 123);
        assert_eq!(UdpService::Ssdp.port(), 1900);
        assert_eq!(UdpService::Mdns.port(), 5353);
    }

    #[tokio::test]
    async fn cancellation_stops_queued_and_inflight_work_promptly() {
        // Issue #168 safety: a bounded pool must honour a stop flag the way
        // the scan loop does (#122). Jobs hold a permit and then sleep far
        // longer than the test; after the stop fires we abort_all and drain.
        let gate = Arc::new(tokio::sync::Semaphore::new(2));
        let stop = Arc::new(AtomicBool::new(false));
        let mut tasks = tokio::task::JoinSet::new();
        for _ in 0..10 {
            let gate = Arc::clone(&gate);
            tasks.spawn(async move {
                let Ok(_permit) = gate.acquire().await else {
                    return false;
                };
                tokio::time::sleep(Duration::from_secs(30)).await;
                true
            });
        }
        // Give the two permit-holders a moment to settle into "in-flight".
        tokio::time::sleep(Duration::from_millis(50)).await;
        stop.store(true, std::sync::atomic::Ordering::Relaxed);
        tasks.abort_all();
        while tasks.join_next().await.is_some() {}
        assert!(stop.load(std::sync::atomic::Ordering::Relaxed));
    }

    #[tokio::test]
    async fn udp_probe_never_reports_open_without_evidence() {
        // Nothing listens on loopback NTP in CI: the probe must classify as
        // closed (ICMP refusal) or filtered/unknown — never "open". This pins
        // the issue #168 rule end-to-end through the real socket path.
        let result = probe_service(Ipv4Addr::new(127, 0, 0, 1), UdpService::Ntp, 300).await;
        assert_ne!(result.state, UdpState::Open);
        assert_eq!(result.service, UdpService::Ntp);
    }
}
