// Scan profiles and target-scope safeguards (issue #16).
//
// Profiles bundle a name, a set of IPv4 CIDR targets, a port list and optional
// rate limits. Everything is validated *here in the backend* — the UI can be
// bypassed or buggy, but the scan loop only ever sees normalized, bounded
// input. Profiles round-trip through JSON with an explicit schema version so
// exported files stay readable by future versions.

use std::collections::BTreeSet;
use std::net::Ipv4Addr;

/// Bumped whenever the on-disk/export format changes in a breaking way.
#[allow(dead_code)] // consumed by the frontend import/export flow and tests
pub const PROFILE_SCHEMA_VERSION: u32 = 1;
/// Hard cap on total addresses a single profile may target (16 x /24).
pub const MAX_TOTAL_TARGETS: usize = 4096;
/// Widest and narrowest CIDR masks accepted for a single target.
pub const MIN_PREFIX: u8 = 16;
pub const MAX_PREFIX: u8 = 30;
pub const MAX_PROFILE_PORTS: usize = 256;
pub const MIN_TIMEOUT_MS: u64 = 50;
pub const MAX_TIMEOUT_MS: u64 = 10_000;
pub const MAX_CONCURRENCY: usize = 64;

#[derive(serde::Serialize, serde::Deserialize, Clone, Debug, PartialEq)]
pub struct ScanProfile {
    pub name: String,
    /// IPv4 CIDRs, e.g. "192.168.1.0/24".
    pub targets: Vec<String>,
    pub ports: Vec<u16>,
    #[serde(default)]
    pub timeout_ms: Option<u64>,
    #[serde(default)]
    pub concurrency: Option<usize>,
    /// Explicit IPv6 host addresses imported by the user (issue #172). Each is
    /// a single address ("fd00::abc" or "fe80::1%eth0"); optional field so
    /// older profile files round-trip unchanged.
    #[serde(default)]
    pub ipv6_addresses: Vec<String>,
    /// Issue #168: advanced scan knobs (timeouts, concurrency caps, UDP
    /// services, ICMP echo, exclusions). Optional and defaulted so old
    /// profile files keep loading; validated with backend-enforced bounds.
    #[serde(default)]
    pub advanced: Option<crate::advanced::AdvancedOptions>,
}

/// Versioned container for profile import/export.
#[allow(dead_code)]
#[derive(serde::Serialize, serde::Deserialize, Clone, Debug)]
pub struct ProfileFile {
    pub schema_version: u32,
    pub profiles: Vec<ScanProfile>,
}

impl ProfileFile {
    #[allow(dead_code)]
    pub fn new(profiles: Vec<ScanProfile>) -> Self {
        Self {
            schema_version: PROFILE_SCHEMA_VERSION,
            profiles,
        }
    }
}

/// What the UI shows before a scan starts (exact scope + probe count).
#[derive(serde::Serialize, Clone, Debug)]
pub struct PreflightSummary {
    pub profile_name: String,
    pub target_count: usize,
    pub port_count: usize,
    /// target_count * port_count — the TCP probes the scan will send.
    pub probe_count: usize,
    /// True when every expanded target lies inside at least one local
    /// interface prefix (proper CIDR containment; false when no local
    /// interface is known).
    pub all_targets_local: bool,
    pub local_ip: Option<String>,
}

/// Parse one "a.b.c.d/prefix" CIDR into (network, prefix). Host bits must be
/// zero so "192.168.1.5/24" is an ambiguous, rejected input rather than a guess.
fn parse_cidr(raw: &str) -> Result<(Ipv4Addr, u8), String> {
    let (base, mask) = raw
        .split_once('/')
        .ok_or_else(|| format!("Target '{raw}' must be CIDR notation like 192.168.1.0/24"))?;
    // Canonical digits only (#112): Rust's u8 parsing would otherwise accept
    // signed ("+24") and leading-zero ("024") prefixes (and the later trim()
    // would even accept padded whitespace). Reject non-canonical masks so the
    // backend and the frontend demo-target validator share one acceptance class.
    if !mask.chars().all(|c| c.is_ascii_digit()) || mask.len() > 2 {
        return Err(format!("'{}' is not a valid CIDR prefix in '{raw}'", mask));
    }
    let ip: Ipv4Addr = base
        .trim()
        .parse()
        .map_err(|_| format!("'{}' is not a valid IPv4 address", base.trim()))?;
    let prefix: u8 = mask
        .trim()
        .parse()
        .map_err(|_| format!("'{}' is not a valid CIDR prefix in '{raw}'", mask.trim()))?;
    if !(MIN_PREFIX..=MAX_PREFIX).contains(&prefix) {
        return Err(format!(
            "Target '{raw}': prefix /{prefix} out of range (/{}-/{} required)",
            MIN_PREFIX, MAX_PREFIX
        ));
    }
    let host_bits = 32 - prefix as u32;
    let mask_ip = u32::MAX << host_bits;
    if u32::from(ip) & !mask_ip != 0 {
        return Err(format!(
            "Target '{raw}' is ambiguous: network address must have zero host bits (try {})",
            Ipv4Addr::from(u32::from(ip) & mask_ip)
        ));
    }
    Ok((ip, prefix))
}

/// Expand validated CIDRs into a sorted, deduplicated list of host addresses.
pub fn expand_targets(targets: &[String]) -> Result<Vec<Ipv4Addr>, String> {
    if targets.is_empty() {
        return Err("Profile has no targets".to_string());
    }
    let mut set = BTreeSet::new();
    for raw in targets {
        let (network, prefix) = parse_cidr(raw)?;
        let start = u32::from(network);
        let count = 1u32 << (32 - prefix as u32);
        if set.len() + count as usize > MAX_TOTAL_TARGETS {
            return Err(format!(
                "Targets exceed the {MAX_TOTAL_TARGETS}-address cap after adding '{raw}'"
            ));
        }
        for offset in 0..count {
            set.insert(Ipv4Addr::from(start + offset));
        }
    }
    Ok(set.into_iter().collect())
}

/// Full profile validation: name, ports, optional limits, then target expansion.
pub fn validate_profile(profile: &ScanProfile) -> Result<ScanProfile, String> {
    let name = profile.name.trim();
    if name.is_empty() {
        return Err("Profile name is empty".to_string());
    }
    if name.chars().count() > 40 {
        return Err("Profile name is longer than 40 characters".to_string());
    }
    if profile.ports.is_empty() {
        return Err(format!("Profile '{}' has no ports", name));
    }
    if profile.ports.len() > MAX_PROFILE_PORTS {
        return Err(format!(
            "Profile '{}': too many ports (max {MAX_PROFILE_PORTS})",
            name
        ));
    }
    if profile.ports.contains(&0) {
        return Err(format!("Profile '{name}': port 0 is not a valid target"));
    }
    if let Some(timeout) = profile.timeout_ms
        && !(MIN_TIMEOUT_MS..=MAX_TIMEOUT_MS).contains(&timeout)
    {
        return Err(format!(
            "Profile '{name}': timeout must be {MIN_TIMEOUT_MS}-{MAX_TIMEOUT_MS} ms"
        ));
    }
    if let Some(conc) = profile.concurrency
        && (conc == 0 || conc > MAX_CONCURRENCY)
    {
        return Err(format!(
            "Profile '{name}': concurrency must be 1-{MAX_CONCURRENCY}"
        ));
    }
    // Issue #168: advanced options validate against the same hard caps the
    // scan path enforces, so a bad profile fails here instead of mid-scan.
    if let Some(advanced) = &profile.advanced {
        crate::advanced::validate_advanced(
            advanced,
            profile.timeout_ms.unwrap_or(MIN_TIMEOUT_MS),
            profile.concurrency.unwrap_or(1),
        )?;
    }

    // Normalize: trim, dedupe ports (sorted), expand and dedupe targets.
    let mut ports: BTreeSet<u16> = BTreeSet::new();
    ports.extend(profile.ports.iter().copied());
    let trimmed_targets: Vec<String> = profile
        .targets
        .iter()
        .map(|t| t.trim().to_string())
        .collect();
    // Expansion validates CIDRs and enforces the address cap; the deduped set
    // is recomputed by the caller when the scan actually starts.
    expand_targets(&trimmed_targets)?;
    // Issue #172: imported explicit v6 list — validate each entry, dedupe,
    // enforce the 256-address ceiling (mirrors ipv6_neighbour::MAX_EXPLICIT_IPV6).
    let ipv6 = validate_ipv6_addresses(&profile.ipv6_addresses)?;

    Ok(ScanProfile {
        name: name.to_string(),
        targets: trimmed_targets,
        ports: ports.into_iter().collect(),
        timeout_ms: profile.timeout_ms,
        concurrency: profile.concurrency,
        ipv6_addresses: ipv6,
        advanced: profile.advanced.clone(),
    })
}

/// Validate an imported explicit IPv6 address list (issue #172): every entry
/// must be a usable unicast v6 address (optional %zone), deduplicated and held
/// under the hard ceiling. Returns the normalized (trimmed) list.
pub fn validate_ipv6_addresses(list: &[String]) -> Result<Vec<String>, String> {
    if list.len() > crate::ipv6_neighbour::MAX_EXPLICIT_IPV6 {
        return Err(format!(
            "IPv6 address list exceeds the {}-address cap",
            crate::ipv6_neighbour::MAX_EXPLICIT_IPV6
        ));
    }
    let mut seen = BTreeSet::new();
    for raw in list {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            continue;
        }
        crate::ipv6_neighbour::parse_explicit_address(trimmed)?;
        seen.insert(trimmed.to_string());
    }
    Ok(seen.into_iter().collect())
}

/// CIDR mask for a prefix length in /0../32. Written to avoid shift overflow:
/// /32 keeps every bit, /0 clears every bit. Lengths above 32 clamp to /32.
fn prefix_mask(prefix_len: u8) -> u32 {
    let prefix = prefix_len.min(32);
    if prefix == 0 {
        0
    } else {
        u32::MAX << (32 - prefix as u32)
    }
}

/// True when `target` lies inside the network `addr/prefix_len`.
///
/// This replaces the old "compare the first three octets" approximation,
/// which was wrong in both directions: a /32 point-to-point interface shares
/// its first three octets with a whole /24 (false all-local), and a wider
/// mask such as /16 contains hosts whose third octet differs from the
/// interface's own (false not-all-local).
pub fn target_in_prefix(target: Ipv4Addr, addr: Ipv4Addr, prefix_len: u8) -> bool {
    let mask = prefix_mask(prefix_len);
    (u32::from(target) & mask) == (u32::from(addr) & mask)
}

/// True when every target host is contained in at least one local interface
/// prefix. An empty prefix list means no local interface is known and the
/// safety gate fails closed.
pub fn all_targets_in_local_prefixes(
    targets: &[Ipv4Addr],
    local_prefixes: &[(Ipv4Addr, u8)],
) -> bool {
    !local_prefixes.is_empty()
        && targets.iter().all(|t| {
            local_prefixes
                .iter()
                .any(|(addr, len)| target_in_prefix(*t, *addr, *len))
        })
}

/// Build the pre-flight summary the UI must show before starting a scan.
///
/// `local_prefixes` are (address, prefix-length) pairs of the local IPv4
/// interfaces. `all_targets_local` is true only when every expanded target
/// lies inside at least one of those prefixes — proper CIDR containment,
/// /32 and arbitrary masks included. With no known local interface the gate
/// fails closed (false), so remote space is never assumed safe by accident.
pub fn preflight(
    profile: &ScanProfile,
    local_prefixes: &[(Ipv4Addr, u8)],
) -> Result<PreflightSummary, String> {
    let validated = validate_profile(profile)?;
    let hosts = expand_targets(&validated.targets)?;
    let all_local = all_targets_in_local_prefixes(&hosts, local_prefixes);
    // Most specific interface owns the display slot; None when nothing known.
    let local_ip = local_prefixes
        .iter()
        .max_by_key(|(_, len)| *len)
        .map(|(addr, _)| addr.to_string());
    Ok(PreflightSummary {
        profile_name: validated.name,
        target_count: hosts.len(),
        port_count: validated.ports.len(),
        probe_count: hosts.len() * validated.ports.len(),
        all_targets_local: all_local,
        local_ip,
    })
}

/// Conservative presets. Targets are supplied by the caller (usually the local
/// /24) so the presets only fix depth and rate limits.
#[allow(dead_code)] // mirrored in the frontend profile editor
pub fn preset_quick_discovery(targets: Vec<String>) -> ScanProfile {
    ScanProfile {
        name: "Quick discovery".to_string(),
        targets,
        ports: vec![80, 443],
        timeout_ms: Some(300),
        concurrency: Some(32),
        ipv6_addresses: vec![],
        advanced: None,
    }
}

#[allow(dead_code)] // mirrored in the frontend profile editor
pub fn preset_standard_inventory(targets: Vec<String>) -> ScanProfile {
    ScanProfile {
        name: "Standard inventory".to_string(),
        targets,
        ports: vec![22, 80, 443, 445, 3389, 8080],
        timeout_ms: Some(1_000),
        concurrency: Some(16),
        ipv6_addresses: vec![],
        advanced: None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn profile(targets: Vec<&str>, ports: Vec<u16>) -> ScanProfile {
        ScanProfile {
            name: "test".to_string(),
            targets: targets.into_iter().map(String::from).collect(),
            ports,
            timeout_ms: None,
            concurrency: None,
            ipv6_addresses: vec![],
            advanced: None,
        }
    }

    #[test]
    fn expands_and_dedupes_cidr_targets() {
        let hosts = expand_targets(&["192.168.1.0/30".to_string()]).unwrap();
        assert_eq!(hosts.len(), 4);
        assert_eq!(hosts[0], Ipv4Addr::new(192, 168, 1, 0));
        assert_eq!(hosts[3], Ipv4Addr::new(192, 168, 1, 3));

        // Overlapping ranges collapse instead of double-counting.
        let hosts =
            expand_targets(&["192.168.1.0/30".to_string(), "192.168.1.0/29".to_string()]).unwrap();
        assert_eq!(hosts.len(), 8, "/30 inside /29 counts once");
    }

    #[test]
    fn rejects_oversized_targets() {
        // /16 = 65536 hosts, over the 4096 cap.
        let err = expand_targets(&["10.0.0.0/16".to_string()]).unwrap_err();
        assert!(err.contains("4096"), "{err}");
    }

    #[test]
    fn rejects_ambiguous_and_malformed_targets() {
        // Host bits set -> ambiguous.
        assert!(expand_targets(&["192.168.1.5/24".to_string()]).is_err());
        // Missing mask.
        assert!(expand_targets(&["192.168.1".to_string()]).is_err());
        // Mask out of range.
        assert!(expand_targets(&["192.168.1.0/12".to_string()]).is_err());
        assert!(expand_targets(&["192.168.1.0/33".to_string()]).is_err());
        // Non-IPv4.
        assert!(expand_targets(&["not-an-ip/24".to_string()]).is_err());
        // Empty list.
        assert!(expand_targets(&[]).is_err());
    }

    #[test]
    fn validates_names_ports_and_limits() {
        assert!(validate_profile(&profile(vec![], vec![80])).is_err()); // no targets
        assert!(validate_profile(&profile(vec!["192.168.1.0/30"], vec![])).is_err()); // no ports
        assert!(validate_profile(&profile(vec!["192.168.1.0/30"], vec![0, 80])).is_err()); // port 0
        let many_ports: Vec<u16> = (1..=257).collect();
        assert!(validate_profile(&profile(vec!["192.168.1.0/30"], many_ports)).is_err());

        let mut blank = profile(vec!["192.168.1.0/30"], vec![80]);
        blank.name = "   ".to_string();
        assert!(validate_profile(&blank).is_err());

        let mut slow = profile(vec!["192.168.1.0/30"], vec![80]);
        slow.timeout_ms = Some(99_999);
        assert!(validate_profile(&slow).is_err());
        let mut wild = profile(vec!["192.168.1.0/30"], vec![80]);
        wild.concurrency = Some(0);
        assert!(validate_profile(&wild).is_err());
    }

    #[test]
    fn normalizes_valid_profiles() {
        let mut p = profile(vec!["192.168.1.0/30", "192.168.1.0/30"], vec![443, 80, 443]);
        p.name = "  Home  ".to_string();
        let ok = validate_profile(&p).unwrap();
        assert_eq!(ok.name, "Home");
        assert_eq!(ok.ports, vec![80, 443], "deduped and sorted");
    }

    #[test]
    fn containment_handles_32_and_arbitrary_masks() {
        let lo = Ipv4Addr::new(10, 0, 0, 5);
        // /32 point-to-point: only the exact address is inside.
        assert!(target_in_prefix(Ipv4Addr::new(10, 0, 0, 5), lo, 32));
        assert!(!target_in_prefix(Ipv4Addr::new(10, 0, 0, 6), lo, 32));
        // Arbitrary mask /20 (255.255.240.0).
        assert!(target_in_prefix(Ipv4Addr::new(10, 0, 12, 5), lo, 20));
        assert!(!target_in_prefix(Ipv4Addr::new(10, 0, 32, 5), lo, 20));
        // /31 keeps both addresses of the pair.
        assert!(target_in_prefix(Ipv4Addr::new(10, 0, 0, 4), lo, 31));
        // Wider /16: the third octet may differ from the interface's own.
        assert!(target_in_prefix(
            Ipv4Addr::new(192, 168, 9, 9),
            Ipv4Addr::new(192, 168, 5, 5),
            16
        ));
        // /0 contains everything; over-long lengths clamp instead of panicking.
        assert!(target_in_prefix(Ipv4Addr::new(8, 8, 8, 8), lo, 0));
        assert!(target_in_prefix(lo, lo, 40));
    }

    #[test]
    fn all_targets_local_gate_catches_both_error_directions() {
        // False positive of the old first-3-octets gate: a /32 interface
        // shares the first three octets with a whole /24 but contains only
        // itself, so the old gate falsely reported all-local.
        let hosts_24 = expand_targets(&["192.168.1.0/24".to_string()]).unwrap();
        assert!(!all_targets_in_local_prefixes(
            &hosts_24,
            &[(Ipv4Addr::new(192, 168, 1, 10), 32)]
        ));

        // False negative of the old gate: a /16 interface contains hosts
        // whose third octet differs, which the old gate called non-local.
        let hosts_far = expand_targets(&["192.168.9.0/30".to_string()]).unwrap();
        assert!(all_targets_in_local_prefixes(
            &hosts_far,
            &[(Ipv4Addr::new(192, 168, 5, 5), 16)]
        ));

        // The issue's literal example: 10.0.0.5 vs local 192.168.1.10 is
        // not contained — the gate must say false.
        let single = vec![Ipv4Addr::new(10, 0, 0, 5)];
        assert!(!all_targets_in_local_prefixes(
            &single,
            &[(Ipv4Addr::new(192, 168, 1, 10), 24)]
        ));

        // Mixed interfaces: each target needs only one containing prefix.
        let mixed = vec![Ipv4Addr::new(192, 168, 1, 7), Ipv4Addr::new(10, 2, 0, 3)];
        assert!(all_targets_in_local_prefixes(
            &mixed,
            &[
                (Ipv4Addr::new(192, 168, 1, 10), 24),
                (Ipv4Addr::new(10, 2, 0, 1), 16),
            ]
        ));

        // No local interface known: fails closed.
        assert!(!all_targets_in_local_prefixes(&single, &[]));
    }

    #[test]
    fn preflight_counts_probes_and_flags_remote_targets() {
        let p = profile(vec!["192.168.1.0/30"], vec![80, 443]);
        let summary = preflight(&p, &[(Ipv4Addr::new(192, 168, 1, 10), 24)]).unwrap();
        assert_eq!(summary.target_count, 4);
        assert_eq!(summary.probe_count, 8);
        assert!(summary.all_targets_local);
        assert_eq!(summary.local_ip.as_deref(), Some("192.168.1.10"));

        // Same profile, but the local interface is a /32: the /30 targets
        // are no longer contained, so confirmation is required.
        let narrow = preflight(&p, &[(Ipv4Addr::new(192, 168, 1, 10), 32)]).unwrap();
        assert!(!narrow.all_targets_local);

        let remote = profile(vec!["10.9.9.0/30"], vec![80]);
        let summary = preflight(&remote, &[(Ipv4Addr::new(192, 168, 1, 10), 24)]).unwrap();
        assert!(
            !summary.all_targets_local,
            "confirmation should be required"
        );

        // No local interface at all: fails closed, no local_ip shown.
        let none = preflight(&p, &[]).unwrap();
        assert!(!none.all_targets_local);
        assert!(none.local_ip.is_none());
    }

    #[test]
    fn profile_file_round_trips_with_schema_version() {
        let file = ProfileFile::new(vec![preset_quick_discovery(vec![
            "192.168.1.0/24".to_string(),
        ])]);
        let json = serde_json::to_string(&file).unwrap();
        assert!(json.contains("\"schema_version\":1"));
        let back: ProfileFile = serde_json::from_str(&json).unwrap();
        assert_eq!(back.schema_version, PROFILE_SCHEMA_VERSION);
        assert_eq!(back.profiles.len(), 1);
        assert_eq!(back.profiles[0].name, "Quick discovery");
    }

    #[test]
    fn advanced_settings_round_trip_and_validate_with_profiles() {
        // Issue #168 acceptance: every new setting survives a profile
        // export/import cycle through the versioned JSON file.
        let mut p = profile(vec!["192.168.1.0/30"], vec![22, 80]);
        p.advanced = Some(crate::advanced::AdvancedOptions {
            tcp_connect_timeout_ms: Some(750),
            banner_read_timeout_ms: Some(2_000),
            host_concurrency: Some(16),
            probe_concurrency: Some(4),
            udp_services: vec![
                crate::advanced::UdpService::Dns,
                crate::advanced::UdpService::Ntp,
            ],
            icmp_echo: true,
            exclusions: vec![
                "192.168.1.5".to_string(),
                "192.168.1.9-192.168.1.10".to_string(),
            ],
        });
        let json = serde_json::to_string(&ProfileFile::new(vec![p.clone()])).unwrap();
        let back: ProfileFile = serde_json::from_str(&json).unwrap();
        assert_eq!(back.profiles[0].advanced, p.advanced);
        validate_profile(&back.profiles[0]).expect("round-tripped profile validates");

        // Out-of-bounds advanced values are rejected by profile validation.
        let mut bad = p;
        bad.advanced.as_mut().unwrap().host_concurrency =
            Some(crate::advanced::MAX_HOST_CONCURRENCY + 1);
        assert!(validate_profile(&bad).is_err());
    }
    #[test]
    fn presets_are_conservative() {
        let quick = preset_quick_discovery(vec!["192.168.1.0/24".to_string()]);
        assert!(quick.timeout_ms.unwrap() <= 1_000);
        let standard = preset_standard_inventory(vec!["192.168.1.0/24".to_string()]);
        assert!(standard.concurrency.unwrap() <= MAX_CONCURRENCY);
        for p in [&quick, &standard] {
            validate_profile(p).expect("presets must validate");
        }
    }

    #[test]
    fn ipv6_address_list_round_trips_and_validates() {
        // Issue #172: imported explicit v6 list survives the JSON round-trip.
        let mut p = profile(vec!["192.168.1.0/30"], vec![80]);
        p.ipv6_addresses = vec![
            "fd12::a1b2".into(),
            "fe80::1%eth0".into(),
            "fd12::a1b2".into(),
        ];
        let ok = validate_profile(&p).unwrap();
        assert_eq!(
            ok.ipv6_addresses,
            vec!["fd12::a1b2", "fe80::1%eth0"],
            "deduped and trimmed"
        );
        let expected = ok.ipv6_addresses.clone(); // captured before the move into ProfileFile
        let json = serde_json::to_string(&ProfileFile::new(vec![ok])).unwrap();
        let back: ProfileFile = serde_json::from_str(&json).unwrap();
        assert_eq!(back.profiles[0].ipv6_addresses, expected);
        // Older files without the field deserialize with the empty default.
        let legacy = serde_json::from_str::<ScanProfile>(r#"{"name":"old","targets":["192.168.1.0/24"],"ports":[80],"timeout_ms":null,"concurrency":null}"#).unwrap();
        assert!(legacy.ipv6_addresses.is_empty());
        // Garbage entries are rejected; prefixes-in-the-list are rejected too.
        let mut bad = profile(vec!["192.168.1.0/30"], vec![80]);
        bad.ipv6_addresses = vec!["fd12::/64".into()];
        assert!(validate_profile(&bad).is_err());
    }
}
