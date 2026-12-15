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
    /// True when every target contains the local adapter address.
    pub all_targets_local: bool,
    pub local_ip: Option<String>,
}

/// Parse one "a.b.c.d/prefix" CIDR into (network, prefix). Host bits must be
/// zero so "192.168.1.5/24" is an ambiguous, rejected input rather than a guess.
fn parse_cidr(raw: &str) -> Result<(Ipv4Addr, u8), String> {
    let (base, mask) = raw
        .split_once('/')
        .ok_or_else(|| format!("Target '{raw}' must be CIDR notation like 192.168.1.0/24"))?;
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
    if let Some(timeout) = profile.timeout_ms {
        if !(MIN_TIMEOUT_MS..=MAX_TIMEOUT_MS).contains(&timeout) {
            return Err(format!(
                "Profile '{name}': timeout must be {MIN_TIMEOUT_MS}-{MAX_TIMEOUT_MS} ms"
            ));
        }
    }
    if let Some(conc) = profile.concurrency {
        if conc == 0 || conc > MAX_CONCURRENCY {
            return Err(format!(
                "Profile '{name}': concurrency must be 1-{MAX_CONCURRENCY}"
            ));
        }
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

    Ok(ScanProfile {
        name: name.to_string(),
        targets: trimmed_targets,
        ports: ports.into_iter().collect(),
        timeout_ms: profile.timeout_ms,
        concurrency: profile.concurrency,
    })
}

/// Build the pre-flight summary the UI must show before starting a scan.
pub fn preflight(
    profile: &ScanProfile,
    local_ip: Option<Ipv4Addr>,
) -> Result<PreflightSummary, String> {
    let validated = validate_profile(profile)?;
    let hosts = expand_targets(&validated.targets)?;
    let all_local = match local_ip {
        Some(ip) => hosts.iter().all(|h| h.octets()[0..3] == ip.octets()[0..3]),
        None => false,
    };
    Ok(PreflightSummary {
        profile_name: validated.name,
        target_count: hosts.len(),
        port_count: validated.ports.len(),
        probe_count: hosts.len() * validated.ports.len(),
        all_targets_local: all_local,
        local_ip: local_ip.map(|ip| ip.to_string()),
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
    fn preflight_counts_probes_and_flags_remote_targets() {
        let p = profile(vec!["192.168.1.0/30"], vec![80, 443]);
        let summary = preflight(&p, Some(Ipv4Addr::new(192, 168, 1, 10))).unwrap();
        assert_eq!(summary.target_count, 4);
        assert_eq!(summary.probe_count, 8);
        assert!(summary.all_targets_local);

        let remote = profile(vec!["10.9.9.0/30"], vec![80]);
        let summary = preflight(&remote, Some(Ipv4Addr::new(192, 168, 1, 10))).unwrap();
        assert!(
            !summary.all_targets_local,
            "confirmation should be required"
        );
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
    fn presets_are_conservative() {
        let quick = preset_quick_discovery(vec!["192.168.1.0/24".to_string()]);
        assert!(quick.timeout_ms.unwrap() <= 1_000);
        let standard = preset_standard_inventory(vec!["192.168.1.0/24".to_string()]);
        assert!(standard.concurrency.unwrap() <= MAX_CONCURRENCY);
        for p in [&quick, &standard] {
            validate_profile(p).expect("presets must validate");
        }
    }
}
