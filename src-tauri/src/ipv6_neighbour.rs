// IPv6 candidate enrichment (issue #172).
//
// SLAAC host identifiers are not sequential, so enumerating only the first
// MAX_PREFIX_ADDRS hosts of a /64 misses most real devices. This module
// enriches the probe target list from sources that actually know which
// addresses exist locally:
//   1. OS IPv6 neighbour cache  (Linux `ip -6 neigh`, macOS `ndp -an`;
//      other platforms skip gracefully with a diagnostic — windows-sys
//      GetNeighCache is deferred).
//   2. Interface address tables (/proc/net/if_inet6 on Linux; graceful skip
//      elsewhere).
//   3. Explicit address lists imported by the user (validated in profiles.rs).
//
// The capped enumeration mode stays untouched as a safety guardrail; this is
// an ADDITIVE source. Every candidate keeps its zone/scope id and provenance
// (which source contributed it), duplicates collapse, and the coverage report
// states plainly that a candidate sample is NOT an exhaustive inventory.

use std::collections::BTreeMap;
use std::net::Ipv6Addr;

use crate::ipv6::mask_addr;

/// Hard cap on user-imported explicit IPv6 addresses per profile/command.
pub const MAX_EXPLICIT_IPV6: usize = 256;
/// Defensive ceiling for the merged candidate list (same spirit as the IPv4
/// target cap): candidates are naturally few, but an imported list plus a busy
/// neighbour cache must not grow without bound.
pub const MAX_CANDIDATE_TARGETS: usize = crate::profiles::MAX_TOTAL_TARGETS;

/// One row of the OS neighbour table. `zone` is the %scope text exactly as the
/// OS printed it (name or numeric index); `iface` is the owning interface name
/// when the source provides one (`dev eth0`, `%en0`).
#[derive(Clone, Debug, PartialEq)]
pub struct NeighbourEntry {
    pub addr: Ipv6Addr,
    pub zone: Option<String>,
    pub iface: Option<String>,
    /// NDP state as printed (REACHABLE/STALE/FAILED/...); None when the source
    /// does not report it.
    pub state: Option<String>,
}

/// A probe target contributed by exactly one discovery source. Deduplicated
/// across sources by (address bits, interface name) with provenance kept from
/// the first contributing source (priority order: explicit > neighbour > table).
#[derive(Clone, Debug, PartialEq)]
pub struct CandidateTarget {
    pub addr: Ipv6Addr,
    pub zone: Option<String>,
    pub iface: Option<String>,
    pub source: &'static str,
}

/// Merged, deduplicated candidate set plus per-source contribution counts.
#[derive(Clone, Debug)]
pub struct CandidateSet {
    pub targets: Vec<CandidateTarget>,
    /// source name -> number of candidates FIRST attributed to that source.
    pub source_counts: BTreeMap<String, usize>,
    /// Entries seen but outside the requested prefix (reported, not probed).
    pub off_prefix: usize,
}

/// Coverage summary the UI must show: never imply a capped/candidate sample is
/// a complete inventory of the prefix.
#[derive(serde::Serialize, Clone, Debug)]
#[serde(rename_all = "camelCase")]
pub struct CoverageReport {
    pub prefix: String,
    pub prefix_len: u8,
    /// 2^(128-len) as decimal TEXT (u128 overflow-safe across the wire).
    pub total_addrs: String,
    pub source_counts: BTreeMap<String, usize>,
    pub candidates: usize,
    pub probed: usize,
    pub note: String,
}

#[cfg(any(target_os = "linux", test))]
const NDP_STATES: [&str; 6] = [
    "REACHABLE",
    "STALE",
    "DELAY",
    "PROBE",
    "FAILED",
    "INCOMPLETE",
];

/// Split "fe80::1%eth0" into (base, zone). Returns base unchanged when no '%'.
fn split_zone(raw: &str) -> (&str, Option<&str>) {
    match raw.split_once('%') {
        Some((base, zone)) if !base.is_empty() && !zone.is_empty() => (base, Some(zone)),
        _ => (raw, None),
    }
}

/// Parse one Linux `ip -6 neigh` line. Format: "<addr> dev <iface> [lladdr
/// <mac>] [router] <STATE>". Malformed lines yield None (skipped by callers).
#[cfg(any(target_os = "linux", test))]
pub fn parse_ip_neigh_line(line: &str) -> Option<NeighbourEntry> {
    let cols: Vec<&str> = line.split_whitespace().collect();
    if cols.len() < 3 {
        return None;
    }
    let (base, zone) = split_zone(cols[0]);
    let Ok(addr) = base.parse::<Ipv6Addr>() else {
        return None;
    };
    let dev_pos = cols.iter().position(|c| *c == "dev")?;
    let iface = cols.get(dev_pos + 1).map(|s| s.to_string());
    // The state keyword sits last when present (REACHABLE/STALE/FAILED/...).
    let last = cols[cols.len() - 1];
    let state = if NDP_STATES.contains(&last) {
        Some(last.to_string())
    } else {
        None
    };
    Some(NeighbourEntry {
        addr,
        zone: zone.map(str::to_string),
        iface,
        state,
    })
}

/// Parse one macOS `ndp -an` line: "<addr>[%iface] [counters...]". A leading
/// '?' (incomplete entry marker) is stripped. Counters are numeric and ignored.
#[allow(dead_code)] // only wired on macOS builds; kept cross-platform for tests
pub fn parse_ndp_line(line: &str) -> Option<NeighbourEntry> {
    let cols: Vec<&str> = line.split_whitespace().collect();
    if cols.is_empty() {
        return None;
    }
    let first = cols[0].trim_start_matches('?');
    let (base, zone) = split_zone(first);
    let Ok(addr) = base.parse::<Ipv6Addr>() else {
        return None;
    };
    // ndp may print the interface separately as "%en0"; keep it when present.
    let iface = cols
        .get(1)
        .and_then(|c| c.strip_prefix('%'))
        .map(str::to_string)
        .or_else(|| zone.map(str::to_string));
    Some(NeighbourEntry {
        addr,
        zone: zone.map(str::to_string),
        iface,
        state: None,
    })
}

/// Parse a bare IPv6 address with optional %zone suffix. Used for user-imported
/// explicit lists; rejects anything that is not a single v6 host address.
pub fn parse_explicit_address(raw: &str) -> Result<(Ipv6Addr, Option<String>), String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.contains('/') {
        return Err(format!(
            "'{raw}' is not an IPv6 address (prefixes belong in the prefix field)"
        ));
    }
    let (base, zone) = split_zone(trimmed);
    let addr: Ipv6Addr = base
        .parse()
        .map_err(|_| format!("'{raw}' is not a valid IPv6 address"))?;
    if addr.is_multicast() || addr.is_loopback() || addr.is_unspecified() {
        return Err(format!("'{raw}' is not a usable unicast target"));
    }
    Ok((addr, zone.map(str::to_string)))
}

/// True when `addr` lies inside the network `network` at prefix length `len`.
fn in_prefix(addr: Ipv6Addr, network: Ipv6Addr, len: u8) -> bool {
    mask_addr(u128::from(addr), len) == u128::from(network)
}

/// Merge neighbour-cache rows, interface-table addresses and explicit imports
/// into one deduplicated candidate list restricted to the requested prefix.
/// Invalid explicit entries are rejected outright (the UI/backend validation is
/// the first line of defence; this re-checks so a bypassed command still fails).
pub fn build_candidates(
    prefix: &str,
    neighbours: &[NeighbourEntry],
    interfaces: &[(Ipv6Addr, String)],
    explicit: &[String],
) -> Result<CandidateSet, String> {
    let (network, len) = crate::ipv6::parse_prefix(prefix)?;
    let mut seen: BTreeMap<(u128, Option<&str>), CandidateTarget> = BTreeMap::new();
    let mut counts: BTreeMap<String, usize> = BTreeMap::new();
    let mut off_prefix = 0usize;

    let mut bump = |src: &str| *counts.entry(src.to_string()).or_insert(0) += 1;
    // Priority order: explicit imports first (user intent wins), then neighbour
    // cache, then interface table. First-seen provenance is kept.
    for raw in explicit {
        let (addr, zone) = parse_explicit_address(raw)?;
        if !in_prefix(addr, network, len) {
            off_prefix += 1;
            continue;
        }
        let key = (u128::from(addr), None);
        if seen.contains_key(&key) {
            continue; // duplicate of an earlier source
        }
        seen.insert(
            key,
            CandidateTarget {
                addr,
                zone,
                iface: None,
                source: "explicit",
            },
        );
        bump("explicit");
    }
    for entry in neighbours {
        if !in_prefix(entry.addr, network, len) {
            off_prefix += 1;
            continue;
        }
        let key = (u128::from(entry.addr), entry.iface.as_deref());
        if seen.contains_key(&key) {
            continue;
        }
        seen.insert(
            key,
            CandidateTarget {
                addr: entry.addr,
                zone: entry.zone.clone(),
                iface: entry.iface.clone(),
                source: "neighbour-cache",
            },
        );
        bump("neighbour-cache");
    }
    for (addr, iface) in interfaces {
        if !in_prefix(*addr, network, len) {
            off_prefix += 1;
            continue;
        }
        let key = (u128::from(*addr), Some(iface.as_str()));
        if seen.contains_key(&key) {
            continue;
        }
        seen.insert(
            key,
            CandidateTarget {
                addr: *addr,
                zone: None,
                iface: Some(iface.clone()),
                source: "interface-table",
            },
        );
        bump("interface-table");
    }
    if seen.len() > MAX_CANDIDATE_TARGETS {
        return Err(format!(
            "Candidate list exceeds the {MAX_CANDIDATE_TARGETS}-address ceiling"
        ));
    }
    Ok(CandidateSet {
        targets: seen.into_values().collect(),
        source_counts: counts,
        off_prefix,
    })
}

/// Build the coverage report. The note text must state the limitation in terms
/// that a capped/candidate sample is never a complete inventory (issue #172).
pub fn coverage_report(
    prefix: &str,
    counts: &BTreeMap<String, usize>,
    candidates: usize,
    probed: usize,
) -> Result<CoverageReport, String> {
    let (_, len) = crate::ipv6::parse_prefix(prefix)?;
    let total = 1u128.checked_shl((128 - len) as u32).unwrap_or(u128::MAX);
    Ok(CoverageReport {
        prefix: prefix.to_string(),
        prefix_len: len,
        total_addrs: total.to_string(),
        source_counts: counts.clone(),
        candidates,
        probed,
        note: format!(
            "Sampled {candidates} discovered candidate addresses in {prefix}/{len} ({total} possible). Candidate-based discovery is NOT an exhaustive inventory; a capped enumeration sample never represents the full prefix."
        ),
    })
}

/// Solicited-node multicast group derived from an address (RFC 4291 §2.7):
/// ff02::1:ff + low 24 bits. Pure derivation used for discovery planning and
/// future NDP probing; ACTIVE packet transmission is deferred (raw-socket NDP
/// sends are out of scope for this PR — the neighbour cache re-read covers the
/// passive case. Strict per-interface limits apply when it is wired up.
#[allow(dead_code)] // derivation ready for future NDP probing; not yet wired
pub fn solicited_node_group(addr: Ipv6Addr) -> Ipv6Addr {
    let bits = u128::from(addr);
    const FF02: u128 = 0xff02;
    let group = (FF02 << 112) | (1u128 << 32) | (0xffu128 << 24) | (bits & 0x00ff_ffff);
    Ipv6Addr::from(group)
}

/// ---- Runtime collectors (platform-gated; never panic, always diagnose) ----

#[derive(Clone, Debug)]
pub struct NeighbourSource {
    pub entries: Vec<NeighbourEntry>,
    pub diagnostics: Vec<String>,
}

/// Linux: run `ip -6 neigh`. macOS: run `ndp -an`. Other platforms: graceful
/// skip with a diagnostic (Windows GetNeighCache via windows-sys deferred).
pub fn collect_neighbour_cache() -> NeighbourSource {
    #[cfg(target_os = "linux")]
    {
        match std::process::Command::new("ip")
            .args(["-6", "neigh"])
            .output()
        {
            Ok(out) if out.status.success() => {
                let entries = String::from_utf8_lossy(&out.stdout)
                    .lines()
                    .filter_map(parse_ip_neigh_line)
                    .collect();
                NeighbourSource {
                    entries,
                    diagnostics: vec![],
                }
            }
            Ok(out) => NeighbourSource {
                entries: vec![],
                diagnostics: vec![format!(
                    "'ip -6 neigh' failed: {}",
                    String::from_utf8_lossy(&out.stderr).trim()
                )],
            },
            Err(e) => NeighbourSource {
                entries: vec![],
                diagnostics: vec![format!("neighbour cache unavailable: {e}")],
            },
        }
    }
    #[cfg(target_os = "macos")]
    {
        match std::process::Command::new("ndp").args(["-an"]).output() {
            Ok(out) if out.status.success() => {
                let entries = String::from_utf8_lossy(&out.stdout)
                    .lines()
                    .filter_map(parse_ndp_line)
                    .collect();
                NeighbourSource {
                    entries,
                    diagnostics: vec![],
                }
            }
            Ok(out) => NeighbourSource {
                entries: vec![],
                diagnostics: vec![format!(
                    "'ndp -an' failed: {}",
                    String::from_utf8_lossy(&out.stderr).trim()
                )],
            },
            Err(e) => NeighbourSource {
                entries: vec![],
                diagnostics: vec![format!("neighbour cache unavailable: {e}")],
            },
        }
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos")))]
    {
        // Windows/other: GetNeighCache is deferred; skip gracefully so the
        // explicit + interface-table sources still work.
        NeighbourSource {
            entries: vec![],
            diagnostics: vec![
                "neighbour cache source not supported on this platform (deferred)".to_string(),
            ],
        }
    }
}

/// Interface address table: Linux reads /proc/net/if_inet6 directly. Other
/// platforms report a diagnostic and contribute nothing (BSD getifaddrs and
/// Windows GetAdaptersAddresses enumeration deferred to keep this PR bounded).
pub fn collect_interface_addresses() -> (Vec<(Ipv6Addr, String)>, Vec<String>) {
    #[cfg(target_os = "linux")]
    {
        let Ok(raw) = std::fs::read_to_string("/proc/net/if_inet6") else {
            return (
                vec![],
                vec![
                    "interface address table unavailable (/proc/net/if_inet6 missing)".to_string(),
                ],
            );
        };
        let mut out = Vec::new();
        for line in raw.lines() {
            let cols: Vec<&str> = line.split_whitespace().collect();
            if cols.len() < 6 || cols[0].len() != 32 {
                continue;
            }
            let Some(addr) = hex32_to_addr(cols[0]) else {
                continue;
            };
            if addr.is_loopback() || addr.is_unspecified() || addr.is_multicast() {
                continue;
            }
            out.push((addr, cols[5].to_string()));
        }
        (out, vec![])
    }
    #[cfg(not(target_os = "linux"))]
    {
        (
            vec![],
            vec!["interface address table source deferred on this platform".to_string()],
        )
    }
}

/// Decode the 32-hex-digit address column of /proc/net/if_inet6.
#[cfg(target_os = "linux")]
fn hex32_to_addr(hex: &str) -> Option<Ipv6Addr> {
    if hex.len() != 32 || !hex.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    let mut out = [0u8; 16];
    for i in 0..16 {
        out[i] = u8::from_str_radix(&hex[i * 2..i * 2 + 2], 16).ok()?;
    }
    Some(Ipv6Addr::from(out))
}

#[cfg(test)]
mod tests {
    use super::*;

    const IP_NEIGH_FIXTURE: &str = "\
2001:db8:abcd::1 dev eth0 lladdr 52:54:00:12:34:56 REACHABLE
fe80::9c1:2fff:fe8a:1b2c dev wlan0 lladdr 9c:12:ff:8a:1b:2c STALE
fd12:34::a1b2 dev eth0 FAILED
bad-line here
2001:db8:abcd::dead:beef dev wg0 router";

    #[test]
    fn parses_linux_neighbour_rows_preserving_zone_and_iface() {
        let entries: Vec<NeighbourEntry> = IP_NEIGH_FIXTURE
            .lines()
            .filter_map(parse_ip_neigh_line)
            .collect();
        // The malformed line is skipped; the four well-formed rows parse.
        assert_eq!(entries.len(), 4);
        let first = &entries[0];
        assert_eq!(first.addr.to_string(), "2001:db8:abcd::1");
        assert_eq!(first.iface.as_deref(), Some("eth0"));
        assert_eq!(first.state.as_deref(), Some("REACHABLE"));
        // FAILED entries are kept (a probed-and-failed address is still a
        // known host candidate) with its state preserved.
        let failed = entries
            .iter()
            .find(|e| e.addr.to_string() == "fd12:34::a1b2")
            .unwrap();
        assert_eq!(failed.state.as_deref(), Some("FAILED"));
        // A row without a state keyword parses with state None.
        assert!(
            entries
                .iter()
                .any(|e| e.addr.to_string() == "2001:db8:abcd::dead:beef" && e.state.is_none())
        );
    }

    #[test]
    fn parses_ndp_rows_with_percent_zone() {
        let lines = "\
fe80::9c1:2fff:fe8a:1b2c %en0 1 8 0
?fd12:34::5 2 0 1";
        let entries: Vec<NeighbourEntry> = lines.lines().filter_map(parse_ndp_line).collect();
        assert_eq!(entries.len(), 2);
        // Interface identity survives parsing (ndp prints it as a separate %token).
        assert_eq!(entries[0].iface.as_deref(), Some("en0"));
        // An address with its own %zone keeps that scope id.
        let zoned: Vec<NeighbourEntry> = "fe80::9c1:2fff:fe8a:1b2c%en0 1 8 0"
            .lines()
            .filter_map(parse_ndp_line)
            .collect();
        assert_eq!(zoned[0].zone.as_deref(), Some("en0"));
        assert_eq!(entries[1].addr.to_string(), "fd12:34::5");
    }

    #[test]
    fn explicit_list_validation() {
        assert!(parse_explicit_address("fd00::1").is_ok());
        assert!(parse_explicit_address("fe80::1%eth0").is_ok());
        assert!(
            parse_explicit_address("fd00::/64").is_err(),
            "prefix text rejected"
        );
        assert!(parse_explicit_address("not-an-ip").is_err());
        assert!(
            parse_explicit_address("ff02::1").is_err(),
            "multicast rejected"
        );
    }

    #[test]
    fn candidates_dedupe_with_provenance_and_prefix_filter() {
        let neighbours = vec![
            NeighbourEntry {
                addr: "fd12:34::a1b2".parse().unwrap(),
                zone: None,
                iface: Some("eth0".into()),
                state: None,
            },
            // Off-prefix neighbour must be counted, never probed.
            NeighbourEntry {
                addr: "2001:db8::1".parse().unwrap(),
                zone: None,
                iface: Some("wlan0".into()),
                state: None,
            },
        ];
        let interfaces = vec![
            (
                "fd12:34::a1b2".parse::<Ipv6Addr>().unwrap(),
                "eth0".to_string(),
            ),
            (
                "fd12:34::9".parse::<Ipv6Addr>().unwrap(),
                "eth0".to_string(),
            ),
        ];
        let set = build_candidates(
            "fd12:34::/64",
            &neighbours,
            &interfaces,
            &["fd12:34::c3".to_string()],
        )
        .unwrap();
        // Explicit wins provenance for its own address; the neighbour/table
        // duplicate collapses into the single neighbour-cache entry.
        assert_eq!(set.targets.len(), 3);
        assert_eq!(set.source_counts.get("explicit").copied(), Some(1));
        assert_eq!(set.source_counts.get("neighbour-cache").copied(), Some(1));
        assert_eq!(set.source_counts.get("interface-table").copied(), Some(1));
        assert_eq!(set.off_prefix, 1);
    }

    #[test]
    fn invalid_explicit_entry_rejects_the_whole_call() {
        // A bypassed command must not smuggle garbage past validation.
        assert!(build_candidates("fd12::/64", &[], &[], &["bogus".to_string()]).is_err());
    }

    #[test]
    fn coverage_report_never_claims_completeness() {
        let mut counts = BTreeMap::new();
        counts.insert("neighbour-cache".to_string(), 2);
        let report = coverage_report("fd12:34::/64", &counts, 2, 2).unwrap();
        assert_eq!(report.prefix_len, 64);
        assert_eq!(report.total_addrs, "18446744073709551616"); // 2^64
        assert!(
            !report.note.to_lowercase().contains("complete"),
            "note must not imply completeness"
        );
        assert!(
            report.note.contains("NOT an exhaustive"),
            "limitation stated plainly"
        );
    }

    #[test]
    fn solicited_node_group_matches_rfc_shape() {
        // fd00::1 -> ff02::1:ff00:1 (RFC 4291 §2.7 low-24-bit placement).
        let g = solicited_node_group("fd00::1".parse().unwrap());
        assert_eq!(g.to_string(), "ff02::1:ff00:1");
    }
}
