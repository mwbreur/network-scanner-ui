// Learn more about Tauri commands at https://tauri.app/develop/calling-rust/
use std::collections::HashMap;
use std::io::Write;
use std::net::{IpAddr, Ipv4Addr, SocketAddr, UdpSocket};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tauri::{AppHandle, Emitter, Manager, State};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

mod advanced;
mod companion;
mod discovery;
mod dns;
mod fingerprint;
mod ipv4_discover;
mod ipv6;
mod ipv6_discover;
#[cfg(any(target_os = "macos", target_os = "ios"))]
mod ipv6_discover_bsd;
#[cfg(windows)]
mod ipv6_discover_windows;
mod ipv6_neighbour;
mod mdns;
mod profiles;
mod scheduler;
mod snapshots;
mod snmp;
mod ssdp;
mod tls;
#[cfg(unix)]
mod unix_ifaddrs;
mod webhook;

const PORTS_TO_SCAN: &[u16] = &[22, 80, 443, 445, 3389, 8080];
const MAX_PORTS: usize = 256;
// Bound active host scans to avoid creating hundreds of simultaneous socket probes.
const MAX_CONCURRENT_HOSTS: usize = 32;

// Post-scan enrichment fan-out caps (#43). DNS reverse lookups and TLS
// handshakes used to spawn one unbounded job per discovered host; on a
// 4,096-target profile that floods the blocking pool and opens thousands of
// sockets at once. Conservative defaults keep enrichment pressure well below
// the host-probe limit.
const MAX_DNS_ENRICHMENT: usize = 8;
const MAX_TLS_ENRICHMENT: usize = 4;
const STATE_FILE: &str = "network_state.json";

/// #127: resolve the base directory for persistence paths. Normally the Tauri
/// app-data directory (writable and stable regardless of the launch working
/// directory). When the resolver fails the process-cwd fallback remains so
/// scans keep working, but it is logged loudly on every use — a possibly
/// world-writable location must never be silent. Shared by the state,
/// scheduler, background-result and snapshot paths.
pub(crate) fn persistent_base_dir(app: &AppHandle) -> PathBuf {
    if let Ok(dir) = app.path().app_data_dir() {
        return dir;
    }
    let cwd = std::env::current_dir().ok();
    eprintln!(
        "WARNING: Tauri app-data directory unresolved; persistence falls back \
         to '{:?}', which may be world-writable. Fix the app configuration so \
         state lands in the managed app-data directory.",
        cwd
    );
    cwd.unwrap_or_default()
}

/// Where scan state lives: <persistent base>/network_state.json. A legacy
/// `network_state.json` in the old cwd is still read (and migrated) so
/// existing installs keep their history.
fn state_file_for(app: &AppHandle) -> PathBuf {
    persistent_base_dir(app).join(STATE_FILE)
}

fn legacy_state_file() -> PathBuf {
    Path::new(STATE_FILE).to_path_buf()
}

/// Create and sync a state temp file without following a pre-existing path.
fn write_state_temp_exclusive(path: &Path, contents: &[u8]) -> std::io::Result<()> {
    let mut file = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(path)?;
    if let Err(error) = file.write_all(contents).and_then(|_| file.sync_all()) {
        drop(file);
        let _ = std::fs::remove_file(path);
        return Err(error);
    }
    Ok(())
}

/// Write contents to path atomically (#159): create and sync a unique temp
/// sidecar exclusively, then rename over the target. A crash mid-write can
/// only damage the temp file — the saved history is whole-or-absent, never
/// truncated. Pre-existing temp files/symlinks are never followed or removed.
fn write_text_atomic(path: &Path, contents: &[u8]) -> Result<(), String> {
    let stem = path
        .file_stem()
        .map(|name| name.to_string_lossy().into_owned())
        .unwrap_or_else(|| "state".to_string());
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|duration| duration.as_nanos())
        .unwrap_or(0);
    let mut last_error = None;
    for attempt in 0..3u8 {
        let tmp = path.with_file_name(format!(
            ".{stem}.{}.{}-{attempt}.tmp",
            std::process::id(),
            nanos
        ));
        if let Err(error) = write_state_temp_exclusive(&tmp, contents) {
            last_error = Some(error);
            continue;
        }
        match std::fs::rename(&tmp, path) {
            Ok(()) => return Ok(()),
            Err(error) => {
                let _ = std::fs::remove_file(&tmp);
                last_error = Some(error);
            }
        }
    }
    Err(last_error
        .map(|error| error.to_string())
        .unwrap_or_else(|| "state persistence failed".to_string()))
}

/// Read a saved host map from `primary`, falling back to `legacy` (migrating
/// it to `primary` when it exists). Missing files yield an empty map.
///
/// #127: a corrupt state file is now an error instead of a silent empty map —
/// the old `unwrap_or_default()` made truncated history indistinguishable from
/// "nothing saved", and the next scan write would erase it. Migration copy
/// failures are warned loudly instead of vanishing.
fn read_state_with_migration(
    primary: &Path,
    legacy: &Path,
) -> Result<HashMap<String, HostInfo>, String> {
    let mut path = primary;
    if !path.exists() {
        if legacy.exists() {
            // One-time migration: adopt the legacy file. A failed copy is
            // reported — the legacy file is still read directly below, so the
            // data survives, but the operator must know adoption did not stick.
            let parent = primary.parent().unwrap_or(Path::new("."));
            match std::fs::create_dir_all(parent) {
                Ok(()) => match std::fs::read(legacy) {
                    Ok(bytes) => {
                        if let Err(e) = write_text_atomic(primary, &bytes) {
                            eprintln!(
                                "state migration: adopting {} into {} failed: {e}",
                                legacy.display(),
                                primary.display()
                            );
                        }
                    }
                    Err(e) => {
                        eprintln!("state migration: reading {} failed: {e}", legacy.display())
                    }
                },
                Err(e) => eprintln!(
                    "state migration: creating directory {} failed: {e}",
                    parent.display()
                ),
            }
            path = legacy;
        } else {
            return Ok(HashMap::new());
        }
    }
    let content = std::fs::read_to_string(path).map_err(|e| e.to_string())?;
    serde_json::from_str::<HashMap<String, HostInfo>>(&content).map_err(|e| {
        format!(
            "Saved state '{}' is corrupt and was NOT loaded: {e}",
            path.display()
        )
    })
}

#[derive(serde::Serialize, serde::Deserialize, Clone, Debug, PartialEq)]
pub struct HostInfo {
    pub open_ports: Vec<u16>,
    pub services: HashMap<String, String>,
    #[serde(default)]
    pub hostname: Option<String>,
    #[serde(default)]
    pub mac: Option<String>,
    #[serde(default)]
    pub tls: Option<tls::TlsInfo>,
    /// Minimum TCP connect latency observed across the ports probed (milliseconds).
    #[serde(default)]
    pub latency_ms: Option<u64>,
    /// Vendor attributed from the MAC OUI prefix; None when unknown.
    #[serde(default)]
    pub vendor: Option<String>,
}

#[derive(serde::Serialize, Clone, Debug)]
#[serde(rename_all = "camelCase")]
pub struct ScanProgress {
    pub current: usize,
    pub total: usize,
    pub current_ip: String,
    pub is_scanning: bool,
    pub start_time: u64,
    pub end_time: Option<u64>,
}

#[derive(serde::Serialize, Clone, Debug)]
#[serde(rename_all = "camelCase")]
pub struct ScanResult {
    pub hosts: HashMap<String, HostInfo>,
    pub scan_time: u64,
    pub total_scanned: usize,
    pub subnet: String,
    pub local_ip: String,
    /// An interrupted scan (IPv4 Stop, issue #122; IPv6 sweep Stop, issue
    /// #56) returns its partial results instead of failing, so this flag
    /// lets the UI classify them as cancelled rather than an error.
    cancelled: bool,
    /// Issue #168: UDP probe results keyed by IP (open/closed/filteredUnknown).
    /// Empty unless the scan opted into UDP service probes.
    #[serde(default)]
    pub udp_results: HashMap<String, Vec<advanced::UdpProbeResult>>,
    /// Issue #168: hosts that answered an ICMP echo when the toggle is on.
    /// Empty otherwise; liveness evidence only, never a "closed" claim.
    #[serde(default)]
    pub icmp_alive_hosts: Vec<String>,
}

/// Result of one IPv6 prefix sweep: partial results carry `cancelled` so the
/// frontend classifies them as cancelled rather than complete (issue #56).
#[derive(serde::Serialize, Clone, Debug)]
#[serde(rename_all = "camelCase")]
pub struct Ipv6ScanResult {
    pub hosts: HashMap<String, HostInfo>,
    pub scan_time: u64,
    pub total_scanned: usize,
    pub subnet: String,
    pub cancelled: bool,
}

/// Result of one candidate-enriched IPv6 discovery sweep (issue #172): the
/// coverage report states prefix size, per-source candidate counts and the
/// probed count, and its note never implies a complete inventory.
#[derive(serde::Serialize, Clone, Debug)]
#[serde(rename_all = "camelCase")]
pub struct Ipv6CandidateScanResult {
    pub hosts: HashMap<String, HostInfo>,
    pub scan_time: u64,
    pub total_scanned: usize,
    pub subnet: String,
    pub cancelled: bool,
    pub coverage: ipv6_neighbour::CoverageReport,
    /// Platform/source diagnostics (missing tools, skipped sources) — surfaced,
    /// never silent.
    pub diagnostics: Vec<String>,
}

#[derive(serde::Serialize, Clone, Debug)]
pub struct HostState {
    pub ip: String,
    pub info: HostInfo,
    pub status: String,
    pub last_seen: u64,
}

#[derive(Default)]
struct ScanState {
    is_scanning: bool,
    /// IPv6 sweep phase is active (separate from the IPv4 is_scanning flag so a
    /// Stop during IPv6 can be observed and double runs rejected).
    ipv6_scanning: bool,
    should_stop: bool,
    /// Issue #117: whole-scan cancellation token. Set by stop_scan and never
    /// cleared by later IPv6 prefix invocations — only a fresh IPv4 scan launch
    /// resets it, mirroring the frontend's cancelledScanRef semantics.
    user_stopped: bool,
}

/// Issue #73: the shared busy gate. Both scan starters (IPv4 `start_scan` and
/// IPv6 `scan_ipv6_prefix`) refuse when either scan phase is active, so an IPv4
/// scan can never start mid-IPv6 sweep (or vice versa) and the two can never
/// corrupt each other's `should_stop` flag.
fn refuse_if_busy(scan_state: &mut ScanState) -> Result<(), String> {
    if scan_state.is_scanning || scan_state.ipv6_scanning {
        return Err("Scan already in progress".to_string());
    }
    Ok(())
}

/// Issue #117: decision for starting an IPv6 prefix sweep. Busy phases refuse
/// (issue #73 symmetry); a user-requested Stop (`user_stopped`) short-circuits
/// every later prefix with an immediately-cancelled result instead of letting
/// the prefix silently clear the cancellation request.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum V6StartDecision {
    Start,
    RefuseBusy,
    CancelledByUser,
}

pub(crate) fn v6_start_decision(
    is_scanning: bool,
    ipv6_scanning: bool,
    user_stopped: bool,
) -> V6StartDecision {
    if is_scanning || ipv6_scanning {
        return V6StartDecision::RefuseBusy;
    }
    if user_stopped {
        return V6StartDecision::CancelledByUser;
    }
    V6StartDecision::Start
}

#[cfg(test)]
mod v6_start_gate_tests {
    use super::*;

    #[test]
    fn clean_state_starts_the_sweep() {
        assert_eq!(
            v6_start_decision(false, false, false),
            V6StartDecision::Start
        );
    }

    #[test]
    fn busy_phases_refuse_regardless_of_stop_token() {
        assert_eq!(
            v6_start_decision(true, false, false),
            V6StartDecision::RefuseBusy
        );
        assert_eq!(
            v6_start_decision(false, true, false),
            V6StartDecision::RefuseBusy
        );
        assert_eq!(
            v6_start_decision(false, true, true),
            V6StartDecision::RefuseBusy
        );
    }

    #[test]
    fn user_stop_survives_across_prefix_boundaries_issue_117() {
        // Per-phase state was cleared at the previous prefix's end, yet the
        // whole-scan token must still reject the next invocation.
        assert_eq!(
            v6_start_decision(false, false, true),
            V6StartDecision::CancelledByUser
        );
    }
}

type ScanStateMutex = Arc<Mutex<ScanState>>;

/// Identify the local IPv4 adapter address for this machine (issue #42).
///
/// Order of preference:
/// 1. Enumerate real adapter addresses per platform (getifaddrs on Unix/macOS,
///    GetAdaptersAddresses on Windows) and pick a scannable one — no default
///    route required, so offline/isolated LANs keep working.
/// 2. Fall back to route-based identification toward an on-link probe derived
///    from an explicitly supplied target CIDR (never a public destination).
/// 3. Last resort: the historical connect-to-8.8.8.8 trick, kept only for
///    machines whose stacks defeat both enumerations above.
pub(crate) fn get_local_ip(target_probe: Option<Ipv4Addr>) -> Option<Ipv4Addr> {
    if let Some(picked) = crate::ipv4_discover::pick_scannable(crate::ipv4_discover::enumerate()) {
        return Some(picked.addr);
    }
    if let Some(probe) = target_probe
        && let Some(ip) = crate::ipv4_discover::local_ip_via_route(probe)
    {
        return Some(ip);
    }
    let socket = UdpSocket::bind("0.0.0.0:0").ok()?;
    socket.connect("8.8.8.8:80").ok()?;
    match socket.local_addr().ok()?.ip() {
        IpAddr::V4(ipv4) => Some(ipv4),
        _ => None,
    }
}

/// Validate a user-supplied port list; None falls back to the defaults.
pub(crate) fn validate_ports(ports: Option<Vec<u16>>) -> Result<Vec<u16>, String> {
    let Some(list) = ports else {
        return Ok(PORTS_TO_SCAN.to_vec());
    };
    if list.is_empty() {
        return Err("Port list is empty".to_string());
    }
    if list.len() > MAX_PORTS {
        return Err(format!("Too many ports (max {MAX_PORTS})"));
    }
    let mut unique: std::collections::BTreeSet<u16> = std::collections::BTreeSet::new();
    for port in list {
        if port == 0 {
            return Err("Port 0 is not a valid target".to_string());
        }
        unique.insert(port);
    }
    Ok(unique.into_iter().collect())
}

/// Validate scan controls supplied by a profile or the frontend.
pub(crate) fn validate_scan_limits(
    timeout_ms: Option<u64>,
    concurrency: Option<usize>,
) -> Result<(u64, usize), String> {
    let timeout = timeout_ms.unwrap_or(150);
    if !(50..=10_000).contains(&timeout) {
        return Err("Scan timeout must be 50-10000 ms".to_string());
    }
    let parallel = concurrency.unwrap_or(MAX_CONCURRENT_HOSTS);
    if parallel == 0 || parallel > profiles::MAX_CONCURRENCY {
        return Err(format!(
            "Scan concurrency must be 1-{}",
            profiles::MAX_CONCURRENCY
        ));
    }
    Ok((timeout, parallel))
}

/// Parse a subnet base like "192.168.1", "192.168.1.0" or "192.168.1.0/24" into its
/// first three octets. None falls back to the local adapter's /24.
pub(crate) fn parse_subnet_prefix(
    subnet: Option<&str>,
    local: Ipv4Addr,
) -> Result<[u8; 3], String> {
    let o = local.octets();
    let Some(raw) = subnet.map(str::trim).filter(|s| !s.is_empty()) else {
        return Ok([o[0], o[1], o[2]]);
    };
    let (base, mask) = raw.split_once('/').unwrap_or((raw, "24"));
    if mask != "24" {
        return Err("Only /24 subnets are supported".to_string());
    }
    let parts: Vec<&str> = base.split('.').collect();
    if parts.len() != 3 && parts.len() != 4 {
        return Err(format!(
            "Subnet '{raw}' must look like 192.168.1 or 192.168.1.0/24"
        ));
    }
    let mut prefix = [0u8; 3];
    for (i, slot) in prefix.iter_mut().enumerate() {
        let value: u16 = parts[i]
            .parse()
            .map_err(|_| format!("'{}' is not a number in subnet '{raw}'", parts[i]))?;
        if value > 255 {
            return Err(format!("Octet {value} is out of range in subnet '{raw}'"));
        }
        *slot = value as u8;
    }
    if parts.len() == 4 && parts[3] != "0" {
        return Err("Network portion must end in .0 for a /24 scan".to_string());
    }
    Ok(prefix)
}

fn parse_banner_details(port: u16, raw_str: &str) -> String {
    if raw_str.contains("SSH-") {
        return raw_str
            .lines()
            .next()
            .unwrap_or("SSH Daemon")
            .trim()
            .to_string();
    }
    if raw_str.contains("HTTP/") {
        for line in raw_str.lines() {
            if line.to_lowercase().starts_with("server:") {
                return line["server:".len()..].trim().to_string();
            }
        }
        return "Generic Web Server (HTTP Headers Returned)".to_string();
    }
    match port {
        445 => "Microsoft-DS (SMB File Sharing Server)".to_string(),
        3389 => "MS-RDP (Remote Desktop Protocol Server)".to_string(),
        _ => "Unclassified active listener protocol".to_string(),
    }
}

pub(crate) async fn scan_host(
    ip: Ipv4Addr,
    ports: &[u16],
    timeout_ms: u64,
) -> Option<(String, HostInfo)> {
    let mut open_ports = vec![];
    let mut services = HashMap::new();
    let mut min_latency_ms: Option<u64> = None;

    for &port in ports {
        let addr = SocketAddr::new(IpAddr::V4(ip), port);

        let connect_started = Instant::now();
        if let Ok(Ok(mut stream)) =
            tokio::time::timeout(Duration::from_millis(timeout_ms), TcpStream::connect(&addr)).await
        {
            open_ports.push(port);
            let latency = connect_started.elapsed().as_millis() as u64;
            min_latency_ms = Some(min_latency_ms.map_or(latency, |m| m.min(latency)));

            // Probe HTTP ports for a banner. Request lines must be CRLF-terminated;
            // the previous literal-newline form embedded source indentation into the
            // request, and 443 is TLS so a plaintext HEAD there yields garbage.
            if port == 80 || port == 8080 {
                let _ = stream
                    .write_all(b"HEAD / HTTP/1.0\r\nHost: scanner\r\n\r\n")
                    .await;
            }

            let mut banner_buffer = [0u8; 128];
            if let Ok(Ok(bytes_read)) = tokio::time::timeout(
                Duration::from_millis(timeout_ms),
                stream.read(&mut banner_buffer),
            )
            .await
            {
                if bytes_read > 0 {
                    let raw_banner = String::from_utf8_lossy(&banner_buffer[..bytes_read]);
                    let clean_banner = parse_banner_details(port, &raw_banner);
                    services.insert(port.to_string(), clean_banner);
                } else {
                    services.insert(
                        port.to_string(),
                        "Connected (No structural banner returned)".to_string(),
                    );
                }
            } else {
                services.insert(
                    port.to_string(),
                    "Connected (Probe response timeout)".to_string(),
                );
            }
        }
    }

    if !open_ports.is_empty() {
        Some((
            ip.to_string(),
            HostInfo {
                open_ports,
                services,
                hostname: None,
                mac: None,
                tls: None,
                latency_ms: min_latency_ms,
                vendor: None,
            },
        ))
    } else {
        None
    }
}

/// Issue #168: TCP probing with a separate connect timeout and banner-read
/// window, plus bounded per-host probe concurrency. The legacy single-knob
/// `scan_host` above stays untouched for callers that only have one timeout
/// (companion mode), so this is purely additive. Cancellation works through
/// the outer scan loop: aborting the host task drops this JoinSet with it.
pub(crate) async fn scan_host_advanced(
    ip: Ipv4Addr,
    ports: &[u16],
    connect_timeout_ms: u64,
    banner_read_timeout_ms: u64,
    probe_concurrency: usize,
) -> Option<(String, HostInfo)> {
    let gate = Arc::new(tokio::sync::Semaphore::new(
        probe_concurrency.clamp(1, advanced::MAX_PROBE_CONCURRENCY),
    ));
    let mut tasks = tokio::task::JoinSet::new();
    for &port in ports {
        let gate = Arc::clone(&gate);
        tasks.spawn(async move {
            let Ok(_permit) = gate.acquire().await else {
                return None;
            };
            let addr = SocketAddr::new(IpAddr::V4(ip), port);
            let started = Instant::now();
            if let Ok(Ok(mut stream)) = tokio::time::timeout(
                Duration::from_millis(connect_timeout_ms),
                TcpStream::connect(&addr),
            )
            .await
            {
                if port == 80 || port == 8080 {
                    let _ = stream
                        .write_all(b"HEAD / HTTP/1.0\r\nHost: scanner\r\n\r\n")
                        .await;
                }
                let mut banner_buffer = [0u8; 128];
                let service = match tokio::time::timeout(
                    Duration::from_millis(banner_read_timeout_ms),
                    stream.read(&mut banner_buffer),
                )
                .await
                {
                    Ok(Ok(bytes_read)) if bytes_read > 0 => parse_banner_details(
                        port,
                        &String::from_utf8_lossy(&banner_buffer[..bytes_read]),
                    ),
                    Ok(Ok(_)) => "Connected (No structural banner returned)".to_string(),
                    _ => "Connected (Probe response timeout)".to_string(),
                };
                return Some((port, started.elapsed().as_millis() as u64, service));
            }
            None
        });
    }

    let mut open_ports = vec![];
    let mut services = HashMap::new();
    let mut min_latency_ms: Option<u64> = None;
    while let Some(joined) = tasks.join_next().await {
        if let Ok(Some((port, latency, service))) = joined {
            open_ports.push(port);
            services.insert(port.to_string(), service);
            min_latency_ms = Some(min_latency_ms.map_or(latency, |m| m.min(latency)));
        }
    }
    open_ports.sort();

    if !open_ports.is_empty() {
        return Some((
            ip.to_string(),
            HostInfo {
                open_ports,
                services,
                hostname: None,
                mac: None,
                tls: None,
                latency_ms: min_latency_ms,
                vendor: None,
            },
        ));
    }
    None
}
/// Local interface (address, prefix length) pairs for the pre-flight
/// containment gate: every enumerated non-loopback AF_INET address whose
/// platform reported a valid contiguous mask. Empty when enumeration yields
/// nothing usable, which makes the gate fail closed.
fn local_ipv4_prefixes() -> Vec<(Ipv4Addr, u8)> {
    crate::ipv4_discover::enumerate()
        .into_iter()
        .filter(|a| !a.addr.is_loopback() && !a.addr.is_unspecified())
        .filter_map(|a| {
            let len = a
                .netmask
                .as_ref()
                .and_then(crate::ipv4_discover::prefix_len_from_v4_mask)?;
            Some((a.addr, len))
        })
        .collect()
}

/// Pre-flight summary for a profile: exact scope and probe count, so the UI
/// can show what will happen before anything is sent on the wire. The
/// all-local flag uses proper CIDR containment against the local interface
/// prefixes above instead of a first-three-octets approximation (issue #76).
#[tauri::command]
fn preflight_scan_profile(profile_json: String) -> Result<profiles::PreflightSummary, String> {
    let profile: profiles::ScanProfile =
        serde_json::from_str(&profile_json).map_err(|e| format!("Invalid profile JSON: {e}"))?;
    profiles::preflight(&profile, &local_ipv4_prefixes())
}

/// Validate a profile without scanning (used by the profile editor).
#[tauri::command]
fn validate_scan_profile(profile_json: String) -> Result<profiles::ScanProfile, String> {
    let profile: profiles::ScanProfile =
        serde_json::from_str(&profile_json).map_err(|e| format!("Invalid profile JSON: {e}"))?;
    profiles::validate_profile(&profile)
}

// The eight parameters are the stable Tauri IPC command contract; grouping them
// would require a coordinated frontend invoke-payload migration.
#[allow(clippy::too_many_arguments)]
#[tauri::command]
async fn start_scan(
    app: AppHandle,
    state: State<'_, ScanStateMutex>,
    ports: Option<Vec<u16>>,
    subnet: Option<String>,
    targets: Option<Vec<String>>,
    timeout_ms: Option<u64>,
    concurrency: Option<usize>,
    // Issue #168: advanced knobs (timeouts, concurrency caps, UDP services,
    // ICMP echo, exclusions). Optional; validated here with backend bounds.
    advanced: Option<advanced::AdvancedOptions>,
) -> Result<ScanResult, String> {
    // Validate user input before touching shared state so a bad request can never
    // leave the scanner stuck in the busy state.
    let ports = validate_ports(ports)?;
    let (timeout_ms, concurrency) = validate_scan_limits(timeout_ms, concurrency)?;
    // Issue #168: every advanced knob passes backend-enforced bounds before
    // any state is touched; absent fields fall back to the legacy parameters.
    let effective =
        advanced::validate_advanced(&advanced.unwrap_or_default(), timeout_ms, concurrency)?;

    // Resolve the wall-clock timestamp before marking the scan active. If the system clock
    // predates the Unix epoch, return without leaving the scanner stuck in the busy state.
    let start_time = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_err(|e| e.to_string())?
        .as_millis() as u64;
    let started = Instant::now();

    // Issue #42: resolve the local adapter without requiring a public route.
    // Enumeration (getifaddrs / GetAdaptersAddresses) needs no default route at
    // all; an explicitly supplied subnet gives an on-link probe for the route
    // fallback; the historical public-route trick stays only as a last resort.
    let probe = subnet
        .as_deref()
        .and_then(|raw| raw.split('/').next())
        .and_then(|base| base.trim().parse::<Ipv4Addr>().ok())
        .or_else(|| {
            parse_subnet_prefix(subnet.as_deref(), Ipv4Addr::UNSPECIFIED)
                .ok()
                .map(|p| Ipv4Addr::new(p[0], p[1], p[2], 255))
        });
    let local_ip = match get_local_ip(probe) {
        Some(ip) => ip,
        None => {
            if let Ok(mut scan_state) = state.lock() {
                scan_state.is_scanning = false;
                scan_state.should_stop = false;
            }
            return Err("Could not identify local network adapter".to_string());
        }
    };

    {
        let mut scan_state = state.lock().map_err(|e| e.to_string())?;
        // Issue #73: symmetric busy gate — an IPv4 scan must also refuse while
        // an IPv6 sweep is active, otherwise both scans corrupt the shared
        // should_stop flag.
        refuse_if_busy(&mut scan_state)?;

        scan_state.is_scanning = true;
        scan_state.should_stop = false;
        // Issue #117: a genuinely fresh launch clears any previous user stop
        // request so the new scan is not misclassified as cancelled (#79b parity).
        scan_state.user_stopped = false;
    }

    // Profile-style targets (validated + expanded backend-side) take precedence
    // over the legacy single-/24 subnet parameter.
    let target_hosts: Vec<Ipv4Addr> = match targets {
        Some(ref list) if !list.is_empty() => match profiles::expand_targets(list) {
            Ok(hosts) => hosts,
            Err(error) => {
                if let Ok(mut scan_state) = state.lock() {
                    scan_state.is_scanning = false;
                    scan_state.should_stop = false;
                }
                return Err(error);
            }
        },
        _ => {
            let prefix = match parse_subnet_prefix(subnet.as_deref(), local_ip) {
                Ok(prefix) => prefix,
                Err(error) => {
                    if let Ok(mut scan_state) = state.lock() {
                        scan_state.is_scanning = false;
                        scan_state.should_stop = false;
                    }
                    return Err(error);
                }
            };
            let mut hosts: Vec<Ipv4Addr> = Vec::with_capacity(254);
            for i in 1..=254u8 {
                hosts.push(Ipv4Addr::new(prefix[0], prefix[1], prefix[2], i));
            }
            hosts
        }
    };
    // Issue #168: exclude ranges/hosts before any probing; a fully excluded
    // scope is an explicit error, never a silent empty scan. Rebinding here
    // keeps every downstream use (subnet label, target set, task loop) on the
    // filtered list.
    let target_hosts = advanced::apply_exclusions(&target_hosts, &effective.exclusions);
    if target_hosts.is_empty() {
        if let Ok(mut scan_state) = state.lock() {
            scan_state.is_scanning = false;
            scan_state.should_stop = false;
        }
        return Err("Every target host is excluded — nothing left to scan".to_string());
    }

    let subnet = target_hosts
        .first()
        .map(|ip| {
            let o = ip.octets();
            format!("{}.{}.{}.0/24", o[0], o[1], o[2])
        })
        .unwrap_or_else(|| "(empty)".to_string());
    let target_set: std::collections::HashSet<Ipv4Addr> = target_hosts.iter().copied().collect();
    let mut tasks = tokio::task::JoinSet::new();
    let host_limit = Arc::new(tokio::sync::Semaphore::new(concurrency));
    for target_ip in target_hosts {
        // Never probe our own adapter address.
        if target_ip == local_ip {
            continue;
        }
        let ports = ports.clone();
        let host_limit = Arc::clone(&host_limit);
        tasks.spawn(async move {
            // Keep the task lightweight while waiting; only this bounded number
            // of hosts can hold active TCP probes at once.
            let _permit = host_limit
                .acquire_owned()
                .await
                .expect("host scan semaphore remains open");
            // Issue #168: separate connect/banner windows and bounded per-host
            // probe concurrency from the validated advanced settings.
            let result = scan_host_advanced(
                target_ip,
                &ports,
                effective.connect_timeout_ms,
                effective.banner_read_timeout_ms,
                effective.probe_concurrency,
            )
            .await;
            (target_ip.to_string(), result)
        });
    }

    let total_hosts = tasks.len();
    let mut completed = 0usize;
    let mut current_state: HashMap<String, HostInfo> = HashMap::new();
    let mut stopped = false;

    while !tasks.is_empty() {
        tokio::select! {
            result = tasks.join_next() => {
                match result {
                    Some(Ok((ip, host_result))) => {
                        completed += 1;
                        if let Some((_, host_info)) = host_result {
                            current_state.insert(ip.clone(), host_info);
                        }

                        let progress = ScanProgress {
                            current: completed,
                            total: total_hosts,
                            current_ip: ip,
                            is_scanning: true,
                            start_time,
                            end_time: None,
                        };
                        let _ = app.emit("scan-progress", progress);
                    }
                    Some(Err(e)) => {
                        // #123: a panicked host task must not vanish silently.
                        // Count it so progress keeps moving, and log it.
                        completed += 1;
                        eprintln!("host scan task failed: {e}");
                    }
                    None => {}
                }
            }
            _ = tokio::time::sleep(Duration::from_millis(50)) => {
                let should_stop = state.lock()
                    .map(|scan_state| scan_state.should_stop)
                    .unwrap_or(true);
                if should_stop {
                    stopped = true;
                    tasks.abort_all();
                    while tasks.join_next().await.is_some() {}
                    break;
                }
            }
        }
    }

    // Use a monotonic clock for elapsed time; wall-clock adjustments must not abort
    // a scan or produce an underflow in the reported duration.
    let scan_time = started.elapsed().as_millis() as u64;

    // Attach MAC addresses from the kernel ARP table (Linux; empty elsewhere), then
    // resolve hostnames for discovered hosts only. DNS uses blocking std::net inside
    // discovery.rs, so each lookup runs in spawn_blocking with its own short timeout.
    let arp_macs = discovery::read_arp_macs();
    for (ip, info) in current_state.iter_mut() {
        if let Some(mac) = arp_macs.get(ip) {
            info.mac = Some(mac.clone());
        }
    }

    // ARP-based alive-host discovery: any host in the scanned /24 that answered at
    // layer 2 but has no open ports (or was never probed) still shows up as a device.
    // This mirrors NetScanner's ping-sweep behaviour without needing ICMP privileges.
    let local_ip_str = local_ip.to_string();
    for (ip, mac) in &arp_macs {
        if ip == &local_ip_str || current_state.contains_key(ip) {
            continue;
        }
        let Ok(addr) = ip.parse::<Ipv4Addr>() else {
            continue;
        };
        if !target_set.contains(&addr) {
            continue; // outside the scanned scope
        }
        current_state.insert(
            ip.clone(),
            HostInfo {
                open_ports: vec![],
                services: HashMap::new(),
                hostname: None,
                mac: Some(mac.clone()),
                tls: None,
                latency_ms: None,
                vendor: None,
            },
        );
    }

    // Attribute vendors from MAC OUI prefixes (best-effort; unknown -> None).
    for info in current_state.values_mut() {
        if let Some(mac) = &info.mac {
            info.vendor = discovery::vendor_for_mac(mac);
        }
    }

    // Attribute hostnames through a bounded pool (#43): at most
    // MAX_DNS_ENRICHMENT blocking lookups run at once and Stop cancels the
    // queued ones. Unresolvable hosts simply keep hostname None.
    let dns_items: Vec<String> = current_state
        .keys()
        .filter(|ip| ip.parse::<Ipv4Addr>().is_ok())
        .cloned()
        .collect();
    let dns_results = bounded_enrich(
        dns_items,
        MAX_DNS_ENRICHMENT,
        || {
            state
                .lock()
                .map(|scan_state| scan_state.should_stop)
                .unwrap_or(true)
        },
        |ip, gate| {
            tokio::spawn(async move {
                let Ok(_permit) = gate.acquire().await else {
                    return (ip, None);
                };
                match ip.parse::<Ipv4Addr>() {
                    Ok(addr) => {
                        let hostname =
                            tokio::task::spawn_blocking(move || discovery::resolve_hostname(addr))
                                .await
                                .ok()
                                .flatten();
                        (ip, hostname)
                    }
                    Err(_) => (ip, None),
                }
            })
        },
    )
    .await;
    for (ip, hostname) in dns_results {
        if let Some(hostname) = hostname
            && let Some(info) = current_state.get_mut(&ip)
        {
            info.hostname = Some(hostname);
        }
    }

    // Probe TLS certificates for hosts with port 443 open through a second
    // bounded pool (#43): at most MAX_TLS_ENRICHMENT handshakes run at once
    // and Stop cancels the queued ones. A failed or unavailable probe leaves
    // tls as None rather than aborting the scan.
    // Issue #168: optional UDP service probes after the TCP pass. Only a
    // response proves "open"; only an ICMP refusal proves "closed"; silence
    // stays filtered/unknown and is never reported as closed. Cancelled scans
    // skip this pass entirely (#117 parity), and bounded_enrich honours Stop.
    let mut udp_results: HashMap<String, Vec<advanced::UdpProbeResult>> = HashMap::new();
    if !stopped && !effective.udp_services.is_empty() {
        let jobs: Vec<(String, advanced::UdpService)> = target_set
            .iter()
            .filter(|ip| **ip != local_ip)
            .flat_map(|ip| {
                effective
                    .udp_services
                    .iter()
                    .map(move |svc| (ip.to_string(), *svc))
            })
            .collect();
        let banner_window = effective.banner_read_timeout_ms;
        let results = bounded_enrich(
            jobs,
            advanced::MAX_UDP_ENRICHMENT,
            || {
                state
                    .lock()
                    .map(|scan_state| scan_state.should_stop)
                    .unwrap_or(true)
            },
            |(ip, svc), gate| {
                tokio::spawn(async move {
                    let Ok(_permit) = gate.acquire().await else {
                        return None;
                    };
                    let Ok(addr) = ip.parse::<Ipv4Addr>() else {
                        return None;
                    };
                    Some((ip, advanced::probe_service(addr, svc, banner_window).await))
                })
            },
        )
        .await;
        for (ip, result) in results.into_iter().flatten() {
            udp_results.entry(ip).or_default().push(result);
        }
    }

    // Issue #168: optional ICMP echo for hosts the TCP pass found nothing on.
    // A reply proves liveness; silence proves nothing; permission failures are
    // surfaced as diagnostics, never as "closed". The blocking syscall runs in
    // spawn_blocking behind the same bounded pool.
    let mut icmp_alive_hosts: Vec<String> = Vec::new();
    if !stopped && effective.icmp_echo {
        let candidates: Vec<String> = target_set
            .iter()
            .filter(|ip| **ip != local_ip && !current_state.contains_key(&ip.to_string()))
            .map(|ip| ip.to_string())
            .collect();
        let window = effective.connect_timeout_ms.max(300);
        let results = bounded_enrich(
            candidates,
            advanced::MAX_UDP_ENRICHMENT,
            || {
                state
                    .lock()
                    .map(|scan_state| scan_state.should_stop)
                    .unwrap_or(true)
            },
            |ip, gate| {
                let gate = Arc::clone(&gate);
                tokio::spawn(async move {
                    let Ok(_permit) = gate.acquire().await else {
                        return None;
                    };
                    let addr = ip.parse::<Ipv4Addr>().ok()?;
                    let (alive, _detail) =
                        tokio::task::spawn_blocking(move || advanced::icmp_echo(addr, window))
                            .await
                            .unwrap_or((false, String::new()));
                    Some((ip, alive))
                })
            },
        )
        .await;
        for (ip, alive) in results.into_iter().flatten() {
            if alive {
                icmp_alive_hosts.push(ip);
            }
        }
    }

    let tls_items: Vec<String> = current_state
        .iter()
        .filter(|(_, info)| info.open_ports.contains(&443))
        .map(|(ip, _)| ip.clone())
        .collect();
    let tls_results = bounded_enrich(
        tls_items,
        MAX_TLS_ENRICHMENT,
        || {
            state
                .lock()
                .map(|scan_state| scan_state.should_stop)
                .unwrap_or(true)
        },
        |ip, gate| {
            tokio::spawn(async move {
                let Ok(_permit) = gate.acquire().await else {
                    return (ip, None);
                };
                let result = match ip.parse::<Ipv4Addr>() {
                    Ok(addr) => tls::inspect_cert(addr, 443).await,
                    Err(_) => None,
                };
                (ip, result)
            })
        },
    )
    .await;
    for (ip, tls_info) in tls_results {
        if let Some(tls_info) = tls_info
            && let Some(host) = current_state.get_mut(&ip)
        {
            host.tls = Some(tls_info);
        }
    }

    let updated_json = match serde_json::to_string_pretty(&current_state) {
        Ok(json) => json,
        Err(error) => {
            if let Ok(mut scan_state) = state.lock() {
                scan_state.is_scanning = false;
                scan_state.should_stop = false;
            }
            return Err(error.to_string());
        }
    };
    let state_path = state_file_for(&app);
    if let Some(parent) = state_path.parent()
        && let Err(error) = std::fs::create_dir_all(parent)
    {
        if let Ok(mut scan_state) = state.lock() {
            scan_state.is_scanning = false;
            scan_state.should_stop = false;
        }
        return Err(format!("Failed to create state directory: {error}"));
    }
    if let Err(error) = write_text_atomic(&state_path, updated_json.as_bytes()) {
        if let Ok(mut scan_state) = state.lock() {
            scan_state.is_scanning = false;
            scan_state.should_stop = false;
        }
        return Err(error.to_string());
    }

    let final_progress = ScanProgress {
        current: completed,
        total: total_hosts,
        current_ip: if stopped { "Stopped" } else { "Complete" }.to_string(),
        is_scanning: false,
        start_time,
        end_time: Some(start_time + scan_time),
    };
    let _ = app.emit("scan-progress", final_progress);

    // #123: recover from a poisoned mutex. The old code returned Err here
    // (before resetting is_scanning), so an earlier panic while holding the
    // lock would leave the scanner busy forever and wedge every future scan.
    let mut scan_state = match state.lock() {
        Ok(guard) => guard,
        Err(poisoned) => poisoned.into_inner(),
    };
    scan_state.is_scanning = false;
    scan_state.should_stop = false;
    drop(scan_state);

    Ok(ScanResult {
        hosts: current_state,
        scan_time,
        total_scanned: completed,
        subnet,
        local_ip: local_ip.to_string(),
        // #122: a user-stopped IPv4 scan is classified cancelled, matching
        // the IPv6 path's behaviour.
        cancelled: stopped,
        // Issue #168: UDP/ICMP evidence collected after the TCP pass (empty
        // when not opted in or when the scan was cancelled).
        udp_results,
        icmp_alive_hosts,
    })
}

/// Issue #168: backend-authoritative workload preview for the Advanced panel.
/// Validates the same bounds the scan path enforces and returns exact probe
/// counts plus a worst-case duration estimate from the bounded concurrency.
#[tauri::command]
fn preview_advanced_workload(
    advanced: Option<advanced::AdvancedOptions>,
    host_count: usize,
    port_count: usize,
) -> Result<advanced::WorkloadPreview, String> {
    let effective = advanced::validate_advanced(&advanced.unwrap_or_default(), 150, 32)?;
    Ok(advanced::workload_preview(
        host_count.max(1),
        port_count,
        &effective,
    ))
}
#[tauri::command]
async fn stop_scan(state: State<'_, ScanStateMutex>) -> Result<(), String> {
    // #123: a poisoned mutex must not make Stop unreachable.
    let mut scan_state = match state.lock() {
        Ok(guard) => guard,
        Err(poisoned) => poisoned.into_inner(),
    };
    scan_state.should_stop = true;
    // Issue #117: remember this as a whole-scan cancellation, not just a
    // current-phase signal — later IPv6 prefixes must not clear it.
    scan_state.user_stopped = true;
    Ok(())
}

#[tauri::command]
fn get_saved_state(app: AppHandle) -> Result<HashMap<String, HostInfo>, String> {
    read_state_with_migration(&state_file_for(&app), &legacy_state_file())
}

// ---- snapshot commands (issue #15) ----

const RETENTION_FILE: &str = "snapshot_retention.json";

fn retention_path(app: &AppHandle) -> PathBuf {
    snapshots::snapshots_dir(app)
        .parent()
        .unwrap_or(Path::new("."))
        .join(RETENTION_FILE)
}

fn load_retention(app: &AppHandle) -> usize {
    std::fs::read_to_string(retention_path(app))
        .ok()
        .and_then(|raw| serde_json::from_str::<usize>(&raw).ok())
        .unwrap_or(snapshots::DEFAULT_RETENTION)
}

/// Persist a finished scan as an immutable snapshot. `snapshot_json` is a
/// `snapshots::Snapshot` produced by the frontend (which knows the scan
/// outcome: complete / cancelled / failed).
#[tauri::command]
fn save_snapshot(
    app: AppHandle,
    snapshot_json: String,
) -> Result<snapshots::SnapshotSummary, String> {
    let snapshot: snapshots::Snapshot =
        serde_json::from_str(&snapshot_json).map_err(|e| format!("Invalid snapshot JSON: {e}"))?;
    if snapshot.hosts.len() != snapshot.host_count {
        return Err("Snapshot host_count does not match the host map".to_string());
    }
    let dir = snapshots::snapshots_dir(&app);
    std::fs::create_dir_all(&dir).map_err(|e| e.to_string())?;
    let path = snapshots::snapshot_path(&dir, &snapshot.id)?;
    let bytes = serde_json::to_vec(&snapshot).map_err(|e| e.to_string())?;
    // Snapshots are immutable. create_new is atomic and refuses to follow an
    // attacker-planted symlink or overwrite an existing snapshot ID.
    let mut file = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&path)
        .map_err(|e| e.to_string())?;
    std::io::Write::write_all(&mut file, &bytes).map_err(|e| e.to_string())?;
    let summary = snapshot.summary();

    // Enforce retention immediately: drop the oldest files beyond the cap.
    let all = list_snapshot_files(&dir)?;
    let (kept, dropped) = snapshots::apply_retention(all, load_retention(&app));
    let _ = kept;
    for id in dropped {
        if let Ok(path) = snapshots::snapshot_path(&dir, &id) {
            let _ = std::fs::remove_file(path);
        }
    }
    Ok(summary)
}

fn list_snapshot_files(dir: &Path) -> Result<Vec<snapshots::SnapshotSummary>, String> {
    let mut out = Vec::new();
    let entries = match std::fs::read_dir(dir) {
        Ok(entries) => entries,
        Err(_) => return Ok(out),
    };
    for entry in entries.flatten() {
        let Ok(file_type) = entry.file_type() else {
            continue;
        };
        if !file_type.is_file() {
            continue;
        } // do not follow snapshot symlinks
        let path = entry.path();
        if path.extension().and_then(|e| e.to_str()) != Some("json") {
            continue;
        }
        let raw = match std::fs::read_to_string(&path) {
            Ok(raw) => raw,
            Err(_) => continue, // skip unreadable/corrupt files
        };
        if let Ok(snap) = serde_json::from_str::<snapshots::Snapshot>(&raw) {
            out.push(snap.summary());
        }
    }
    Ok(out)
}

/// Newest-first list of snapshot headers.
#[tauri::command]
fn list_snapshots(app: AppHandle) -> Result<Vec<snapshots::SnapshotSummary>, String> {
    let dir = snapshots::snapshots_dir(&app);
    let mut all = list_snapshot_files(&dir)?;
    let (kept, _) = snapshots::apply_retention(std::mem::take(&mut all), load_retention(&app));
    Ok(kept)
}

/// Load one full snapshot (host map included) for historical comparison.
#[tauri::command]
fn load_snapshot(app: AppHandle, id: String) -> Result<snapshots::Snapshot, String> {
    let path = snapshots::snapshot_path(&snapshots::snapshots_dir(&app), &id)?;
    let metadata =
        std::fs::symlink_metadata(&path).map_err(|e| format!("Snapshot '{id}' not found: {e}"))?;
    if !metadata.file_type().is_file() {
        return Err(format!("Snapshot '{id}' is not a regular file"));
    }
    let raw =
        std::fs::read_to_string(&path).map_err(|e| format!("Snapshot '{id}' not found: {e}"))?;
    serde_json::from_str(&raw).map_err(|e| format!("Corrupt snapshot '{id}': {e}"))
}

#[tauri::command]
fn delete_snapshot(app: AppHandle, id: String) -> Result<(), String> {
    // Use the same strict identifier validation as save/load; never allow a
    // renderer-supplied ID to escape the snapshots directory.
    let dir = snapshots::snapshots_dir(&app);
    let path = snapshots::snapshot_path(&dir, &id)?;
    let metadata =
        std::fs::symlink_metadata(&path).map_err(|_| format!("Snapshot '{id}' not found"))?;
    if !metadata.file_type().is_file() {
        return Err(format!("Snapshot '{id}' is not a regular file"));
    }
    std::fs::remove_file(&path).map_err(|_| format!("Snapshot '{id}' could not be deleted"))
}

// ---- SNMP inventory commands (issue #169) ----

const SNMP_SETTINGS_FILE: &str = "snmp-settings.json";

fn snmp_settings_path(app: &AppHandle) -> Result<PathBuf, String> {
    // Fail closed when app-data cannot be resolved (#199): never silently
    // fall back to the current working directory, which may be a shared
    // project/install location rather than private app data.
    app.path()
        .app_data_dir()
        .map_err(|e| format!("Could not resolve app data directory: {e}"))
        .map(|dir| dir.join(SNMP_SETTINGS_FILE))
}

/// Load the local SNMP settings file; missing/corrupt/unresolvable falls back
/// to disabled (fail closed — no community without a readable settings file).
fn load_snmp_settings(app: &AppHandle) -> snmp::SnmpSettings {
    snmp_settings_path(app)
        .ok()
        .and_then(|path| std::fs::read_to_string(path).ok())
        .and_then(|raw| serde_json::from_str::<snmp::SnmpSettings>(&raw).ok())
        .unwrap_or_default()
}

/// Write `bytes` to `path` atomically (#199): stage in a sibling temp file,
/// tighten permissions on Unix (0600 — the file may hold the SNMP community
/// string), then rename over the target. A failed write leaves the previous
/// valid settings untouched; the temp file is cleaned up on error.
///
/// On Windows the per-user ACL of app-data already restricts access, so no
/// extra permission step is applied there.
pub(crate) fn write_private_atomic(path: &Path, bytes: &[u8]) -> std::io::Result<()> {
    let dir = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .ok_or_else(|| {
            std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "settings path has no parent dir",
            )
        })?;
    std::fs::create_dir_all(dir)?;
    let file_name = path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("settings");
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.subsec_nanos())
        .unwrap_or(0);
    let tmp = dir.join(format!(".{file_name}.tmp-{}-{nanos}", std::process::id()));
    let result = (|| -> std::io::Result<()> {
        std::fs::write(&tmp, bytes)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&tmp, std::fs::Permissions::from_mode(0o600))?;
        }
        std::fs::rename(&tmp, path)?;
        Ok(())
    })();
    if result.is_err() {
        let _ = std::fs::remove_file(&tmp);
    }
    result
}

#[tauri::command]
fn snmp_get_settings(app: AppHandle) -> snmp::SnmpSettingsView {
    // Community is never returned - only the redacted view. The flag-aware
    // view also checks whether a keyringed community still resolves (#199).
    snmp_settings_view(&load_snmp_settings(&app), &snmp::OsSecretBackend)
}

/// Redacted view that accounts for a keyringed community (#199): `has_community`
/// reflects the resolved credential, never its value.
fn snmp_settings_view(
    settings: &snmp::SnmpSettings,
    backend: &dyn snmp::SecretBackend,
) -> snmp::SnmpSettingsView {
    let mut view = settings.view();
    if settings.community_in_keyring {
        view.has_community = backend.read().is_some();
    }
    view
}

/// Persist SNMP settings locally (never part of exported profiles/snapshots).
/// The community string moves into the OS credential store when one is
/// available (Keychain / Credential Manager / Secret Service); the JSON then
/// keeps only a reference. Without a store it stays in the app-data file with
/// 0600 permissions. Saving is atomic so a failure cannot leave truncated
/// settings behind (#199).
#[tauri::command]
fn snmp_save_settings(
    app: AppHandle,
    settings_json: String,
) -> Result<snmp::SnmpSettingsView, String> {
    let mut settings: snmp::SnmpSettings =
        serde_json::from_str(&settings_json).map_err(|e| format!("Invalid SNMP settings: {e}"))?;
    // Same bounds discipline as scan profiles.
    settings.timeout_ms = settings
        .timeout_ms
        .clamp(snmp::SNMP_MIN_TIMEOUT_MS, snmp::SNMP_MAX_TIMEOUT_MS);
    settings.retries = settings.retries.min(5);
    if let Some(c) = settings.community.as_mut() {
        c.truncate(64); // community strings are short; bound the field
    }
    // Keyring when available, hardened plaintext file otherwise (#199).
    snmp::place_community(&snmp::OsSecretBackend, &mut settings);
    let path = snmp_settings_path(&app)?;
    let payload = serde_json::to_string_pretty(&settings)
        .map_err(|e| format!("Invalid SNMP settings: {e}"))?;
    write_private_atomic(&path, payload.as_bytes())
        .map_err(|e| format!("Could not save SNMP settings: {e}"))?;
    Ok(snmp_settings_view(&settings, &snmp::OsSecretBackend))
}

/// Opt-in read-only SNMP inventory for one host. Refuses to run until the
/// user has enabled SNMP and configured a community (issue acceptance).
#[tauri::command]
async fn snmp_query(
    app: AppHandle,
    host: String,
    oids: Option<Vec<String>>,
) -> Result<Vec<snmp::FieldRow>, String> {
    let settings = load_snmp_settings(&app);
    if !settings.enabled {
        return Err(
            "SNMP queries are disabled. Enable SNMP in settings first (opt-in).".to_string(),
        );
    }
    let Some(community) =
        snmp::resolve_community(&snmp::OsSecretBackend, &settings).filter(|c| !c.is_empty())
    else {
        return Err("No SNMP community configured.".to_string());
    };
    let ip: std::net::IpAddr = host
        .trim()
        .parse()
        .map_err(|_| format!("'{host}' is not an IP address"))?;
    let cfg = snmp::QueryConfig {
        community,
        timeout: Duration::from_millis(
            settings
                .timeout_ms
                .clamp(snmp::SNMP_MIN_TIMEOUT_MS, snmp::SNMP_MAX_TIMEOUT_MS),
        ),
        retries: settings.retries.min(5),
    };
    let socket = tokio::net::UdpSocket::bind((snmp::snmp_bind_addr(ip), 0))
        .await
        .map_err(|e| format!("Could not bind local socket: {e}"))?;
    socket
        .connect((ip, snmp::SNMP_PORT))
        .await
        .map_err(|e| format!("Connect failed: {e}"))?;

    match oids {
        // Explicit OID list: GET each requested OID; uncatalogued ones Unsupported.
        Some(list) if !list.is_empty() => {
            let mut rows = Vec::new();
            let ts = snmp::now_ms();
            for oid in list.iter().take(32) {
                // Custom read-only OIDs are queryable too (GET-only module);
                // only malformed OID syntax is refused as unsupported.
                if !snmp::is_catalogued_oid(oid) && snmp::ber_encode_oid(oid).is_empty() {
                    rows.push(snmp::FieldRow {
                        oid: oid.clone(),
                        label: "Custom OID".to_string(),
                        value: None,
                        status: snmp::QueryStatus::Unsupported,
                        source: "snmp-v2c",
                        timestamp_ms: ts,
                        confidence: "low",
                    });
                    continue;
                }
                let resp = snmp::get_with_retry(&socket, &cfg, std::slice::from_ref(oid)).await;
                let (value, status) = snmp::classify_field(oid, resp.as_ref());
                rows.push(snmp::FieldRow {
                    oid: oid.clone(),
                    label: "Requested OID".to_string(),
                    value,
                    status,
                    source: "snmp-v2c",
                    timestamp_ms: ts,
                    confidence: if status == snmp::QueryStatus::Ok {
                        "high"
                    } else {
                        "low"
                    },
                });
            }
            Ok(rows)
        }
        _ => Ok(snmp::inventory_query(&socket, &cfg).await),
    }
}

/// Per-device first/last-appearance timelines across all retained snapshots.
#[tauri::command]
fn snapshot_device_timelines(app: AppHandle) -> Result<Vec<snapshots::DeviceTimeline>, String> {
    let dir = snapshots::snapshots_dir(&app);
    let mut accumulator = snapshots::DeviceTimelineAccumulator::default();
    if let Ok(entries) = std::fs::read_dir(&dir) {
        for entry in entries.flatten() {
            let Ok(file_type) = entry.file_type() else {
                continue;
            };
            if !file_type.is_file() {
                continue;
            } // do not follow snapshot symlinks
            let path = entry.path();
            if path.extension().and_then(|e| e.to_str()) != Some("json") {
                continue;
            }
            // Deserialize and release one snapshot at a time. The accumulator
            // retains only compact per-IP timestamps/counts, not every host map.
            if let Ok(raw) = std::fs::read_to_string(&path)
                && let Ok(snapshot) = serde_json::from_str::<snapshots::Snapshot>(&raw)
            {
                accumulator.observe(&snapshot);
            }
        }
    }
    Ok(accumulator.finish())
}

// ---- IPv6 commands (issue #14) ----

// discover_ipv6_prefixes and scan_ipv6_prefix live in this section; they are
// defined further below (kept here as the section anchor from issue #14).
// ---- Fingerprinting commands (issue #12) ----

/// Fingerprint one host from the saved inventory. `useSnmp` opts into a single
/// read-only SNMP v2c GET per host (rate limited, 800ms timeout); passive
/// evidence is always used regardless.
#[tauri::command]
async fn fingerprint_host_cmd(
    app: AppHandle,
    ip: String,
    use_snmp: Option<bool>,
    community: Option<String>,
) -> Result<fingerprint::FingerprintReport, String> {
    let state = read_state_with_migration(&state_file_for(&app), &legacy_state_file())?;
    let info = state
        .get(&ip)
        .cloned()
        .ok_or_else(|| format!("host {ip} not in inventory"))?;
    let community = community.unwrap_or_else(|| "public".to_string());
    Ok(fingerprint::analyze(&ip, &info, use_snmp.unwrap_or(false), &community).await)
}

#[tauri::command]
fn discover_ipv6_prefixes() -> Vec<ipv6::DiscoveredPrefix> {
    ipv6::discover_interfaces()
}

/// Scan one explicit IPv6 prefix (issue #56): bounded parallel probes, real
/// cancellation via the shared scan state, and live progress events. Enumeration
/// is hard-capped in the ipv6 module, so even a mistyped /32 cannot explode.
#[tauri::command]
async fn scan_ipv6_prefix(
    app: AppHandle,
    state: State<'_, ScanStateMutex>,
    prefix: String,
    ports: Option<Vec<u16>>,
    interface_name: Option<String>,
    timeout_ms: Option<u64>,
    concurrency: Option<usize>,
) -> Result<Ipv6ScanResult, String> {
    let ports = validate_ports(ports)?;
    let (timeout_ms, concurrency) = validate_scan_limits(timeout_ms, concurrency)?;
    let started = Instant::now();
    let start_time = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_err(|e| e.to_string())?
        .as_millis() as u64;

    // Mark the IPv6 phase active so Stop pressed during it is observable; a
    // concurrent IPv4 scan is rejected by the same shared busy gate (issue #73).
    {
        let mut scan_state = state.lock().map_err(|e| e.to_string())?;
        match v6_start_decision(
            scan_state.is_scanning,
            scan_state.ipv6_scanning,
            scan_state.user_stopped,
        ) {
            V6StartDecision::RefuseBusy => return Err("Scan already in progress".to_string()),
            V6StartDecision::CancelledByUser => {
                // Issue #117: a stop pressed during an earlier phase rejects this
                // prefix outright — nothing is probed and the caller receives
                // cancelled:true so the UI records the partial result.
                return Ok(Ipv6ScanResult {
                    hosts: HashMap::new(),
                    scan_time: started.elapsed().as_millis() as u64,
                    total_scanned: 0,
                    subnet: prefix,
                    cancelled: true,
                });
            }
            V6StartDecision::Start => {
                scan_state.ipv6_scanning = true;
                // Per-phase working flag only; the whole-scan cancellation token
                // (user_stopped) stays untouched — issue #117.
                scan_state.should_stop = false;
            }
        }
    } // guard dropped before any await: the command future stays Send

    let on_progress = |current: usize, total: usize, current_ip: &str| {
        let _ = app.emit(
            "scan-progress",
            ScanProgress {
                current,
                total,
                current_ip: current_ip.to_string(),
                is_scanning: true,
                start_time,
                end_time: None,
            },
        );
    };
    let should_stop = || {
        state.lock().map(|s| s.should_stop).unwrap_or(true) // lost state ⇒ treat as cancelled
    };

    let outcome_result = ipv6::scan_prefix(
        &prefix,
        &ports,
        timeout_ms,
        interface_name.as_deref(),
        concurrency,
        &on_progress,
        &should_stop,
    )
    .await;

    let elapsed = started.elapsed().as_millis() as u64;
    let final_progress = match &outcome_result {
        Ok(outcome) => ScanProgress {
            current: outcome.scanned,
            total: outcome.total,
            current_ip: if outcome.cancelled {
                "Stopped"
            } else {
                "Complete"
            }
            .to_string(),
            is_scanning: false,
            start_time,
            end_time: Some(start_time + elapsed),
        },
        Err(_) => ScanProgress {
            current: 0,
            total: 0,
            current_ip: "Failed".to_string(),
            is_scanning: false,
            start_time,
            end_time: Some(start_time + elapsed),
        },
    };
    let _ = app.emit("scan-progress", final_progress);

    {
        let mut scan_state = state.lock().map_err(|e| e.to_string())?;
        scan_state.ipv6_scanning = false;
        scan_state.should_stop = false;
        // NOTE: user_stopped intentionally NOT cleared here (#117) — the next
        // prefix invocation must still observe the user's stop request. Only a
        // fresh IPv4 launch resets the token.
    }

    let outcome = outcome_result?;
    let hosts: HashMap<String, HostInfo> = outcome.found.into_iter().collect();
    Ok(Ipv6ScanResult {
        hosts,
        scan_time: elapsed,
        total_scanned: outcome.scanned,
        subnet: prefix,
        cancelled: outcome.cancelled,
    })
}

/// Issue #172: candidate-enriched IPv6 discovery. Targets come from the OS
/// neighbour cache, interface address tables and user-imported explicit lists
/// (validated here in Rust), deduplicated with provenance, then probed with the
/// same bounded-parallel sweep, busy gate and cancellation as the capped prefix
/// mode. The capped enumeration remains available untouched via
/// scan_ipv6_prefix; this path ADDS real-host discovery without pretending the
/// candidate sample is exhaustive.
#[tauri::command]
// Tauri commands flatten every parameter onto the invoke payload; this
// signature mirrors the frontend contract in src/lib/backend.ts (#172), so
// grouping args into a struct would change the wire format for no gain.
#[allow(clippy::too_many_arguments)]
async fn scan_ipv6_candidates(
    app: AppHandle,
    state: State<'_, ScanStateMutex>,
    prefix: String,
    ports: Option<Vec<u16>>,
    interface_name: Option<String>,
    timeout_ms: Option<u64>,
    concurrency: Option<usize>,
    extra_addresses: Option<Vec<String>>,
) -> Result<Ipv6CandidateScanResult, String> {
    let ports = validate_ports(ports)?;
    let (timeout_ms, concurrency) = validate_scan_limits(timeout_ms, concurrency)?;
    // Validate the imported explicit list in Rust before any probing happens.
    let extra = crate::profiles::validate_ipv6_addresses(&extra_addresses.unwrap_or_default())?;
    let started = Instant::now();
    let start_time = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_err(|e| e.to_string())?
        .as_millis() as u64;

    // Same busy gate and user-stop token semantics as the prefix sweep (#73/#117).
    {
        let mut scan_state = state.lock().map_err(|e| e.to_string())?;
        match v6_start_decision(
            scan_state.is_scanning,
            scan_state.ipv6_scanning,
            scan_state.user_stopped,
        ) {
            V6StartDecision::RefuseBusy => return Err("Scan already in progress".to_string()),
            V6StartDecision::CancelledByUser => {
                let coverage = ipv6_neighbour::coverage_report(
                    &prefix,
                    &std::collections::BTreeMap::new(),
                    0,
                    0,
                )?;
                return Ok(Ipv6CandidateScanResult {
                    hosts: HashMap::new(),
                    scan_time: started.elapsed().as_millis() as u64,
                    total_scanned: 0,
                    subnet: prefix,
                    cancelled: true,
                    coverage,
                    diagnostics: vec![],
                });
            }
            V6StartDecision::Start => {
                scan_state.ipv6_scanning = true;
                scan_state.should_stop = false;
            }
        }
    } // guard dropped before any await: the command future stays Send

    // Collect discovery sources (fast, synchronous subprocess/file reads).
    let neighbour = ipv6_neighbour::collect_neighbour_cache();
    let (interface_addrs, iface_diag) = ipv6_neighbour::collect_interface_addresses();
    let mut diagnostics = neighbour.diagnostics;
    diagnostics.extend(iface_diag);
    let candidate_set =
        ipv6_neighbour::build_candidates(&prefix, &neighbour.entries, &interface_addrs, &extra)?;
    if candidate_set.off_prefix > 0 {
        // Honest coverage: discovered addresses outside the requested prefix are
        // reported, never silently dropped.
        diagnostics.push(format!(
            "{} discovered IPv6 address(es) fell outside {} and were not probed",
            candidate_set.off_prefix, prefix
        ));
    }

    // Resolve link-local scope names for candidates whose source gave none.
    let mut targets: Vec<(std::net::Ipv6Addr, Option<String>)> = Vec::new();
    let mut unresolved = 0usize;
    for cand in &candidate_set.targets {
        let iface = match cand.iface.as_deref().filter(|s| !s.is_empty()) {
            Some(name) => Some(name.to_string()),
            None if ipv6::classify_prefix(cand.addr) == "link-local" => {
                match ipv6::interface_for_linklocal(&cand.addr, interface_name.as_deref()) {
                    Some(name) => Some(name),
                    None => {
                        unresolved += 1;
                        continue; // scope unresolvable: never probe with a fake scope
                    }
                }
            }
            _ => None,
        };
        targets.push((cand.addr, iface));
    }
    if unresolved > 0 {
        diagnostics.push(format!(
            "{unresolved} link-local candidates had no resolvable interface scope and were skipped"
        ));
    }

    let on_progress = |current: usize, total: usize, current_ip: &str| {
        let _ = app.emit(
            "scan-progress",
            ScanProgress {
                current,
                total,
                current_ip: current_ip.to_string(),
                is_scanning: true,
                start_time,
                end_time: None,
            },
        );
    };
    let should_stop = || {
        state.lock().map(|s| s.should_stop).unwrap_or(true) // lost state ⇒ treat as cancelled
    };
    // Candidate count for the coverage report, captured before the sweep moves
    // the target list into the probe tasks.
    let candidate_count = targets.len();
    let outcome_result = ipv6::sweep_targets(
        targets,
        &prefix,
        &ports,
        timeout_ms,
        concurrency,
        &on_progress,
        &should_stop,
    )
    .await;

    let elapsed = started.elapsed().as_millis() as u64;
    {
        let mut scan_state = state.lock().map_err(|e| e.to_string())?;
        scan_state.ipv6_scanning = false;
        scan_state.should_stop = false;
    }
    let outcome = outcome_result?;
    let coverage = ipv6_neighbour::coverage_report(
        &prefix,
        &candidate_set.source_counts,
        candidate_count,
        outcome.scanned,
    )?;
    Ok(Ipv6CandidateScanResult {
        hosts: outcome.found.into_iter().collect(),
        scan_time: elapsed,
        total_scanned: outcome.scanned,
        subnet: prefix,
        cancelled: outcome.cancelled,
        coverage,
        diagnostics,
    })
}
/// Multicast discovery listen window (issue #46), in the same validate-then-use
/// spirit as timeout-ms/concurrency for scans.
const MIN_MULTICAST_LISTEN_MS: u64 = 500;
const MAX_MULTICAST_LISTEN_MS: u64 = 10_000;
const DEFAULT_MULTICAST_LISTEN_MS: u64 = 2_500;

#[derive(serde::Serialize, Clone)]
#[serde(rename_all = "camelCase")]
struct DiscoveredDevice {
    ip: String,
    hostname: Option<String>,
    mac: Option<String>,
    vendor: Option<String>,
    /// Provenance of the identity: `"mdns"` or `"ssdp"`.
    source: String,
    /// SSDP hint (SERVER/LOCATION header), if one was advertised.
    detail: Option<String>,
}

#[derive(serde::Serialize)]
#[serde(rename_all = "camelCase")]
struct MulticastDiscoveryResult {
    devices: Vec<DiscoveredDevice>,
    duration_ms: u64,
}

#[tauri::command]
/// Opt-in read-only multicast device discovery (issue #46): one mDNS service
/// query and/or one SSDP `M-SEARCH`, then listen to whatever the LAN answers.
/// Results are presence signals only — ARP fills MAC/vendor where known, and
/// nothing here is ever written into a host's scanned ports or banners.
async fn discover_multicast(
    mdns_enabled: bool,
    ssdp_enabled: bool,
    timeout_ms: Option<u64>,
) -> Result<MulticastDiscoveryResult, String> {
    if !mdns_enabled && !ssdp_enabled {
        return Err("enable at least one discovery protocol (mDNS or SSDP)".into());
    }
    let listen_ms = timeout_ms.unwrap_or(DEFAULT_MULTICAST_LISTEN_MS);
    if !(MIN_MULTICAST_LISTEN_MS..=MAX_MULTICAST_LISTEN_MS).contains(&listen_ms) {
        return Err(format!(
            "timeout-ms must be between {} and {}",
            MIN_MULTICAST_LISTEN_MS, MAX_MULTICAST_LISTEN_MS
        ));
    }
    let listen = Duration::from_millis(listen_ms);
    let started = Instant::now();

    // Both listeners are blocking std-socket loops; run them concurrently on
    // the blocking pool and await both — total wall time ≈ one listen window.
    let mdns_handle = if mdns_enabled {
        Some(tokio::task::spawn_blocking(move || {
            mdns::listen_mdns(listen)
        }))
    } else {
        None
    };
    let ssdp_handle = if ssdp_enabled {
        Some(tokio::task::spawn_blocking(move || {
            ssdp::listen_ssdp(listen)
        }))
    } else {
        None
    };

    let mdns_records: Vec<mdns::MdnsRecord> = match mdns_handle {
        Some(handle) => handle
            .await
            .map_err(|e| format!("mDNS listener failed: {e}"))?,
        None => Vec::new(),
    };
    let ssdp_messages: Vec<(SocketAddr, ssdp::SsdpMessage)> = match ssdp_handle {
        Some(handle) => handle
            .await
            .map_err(|e| format!("SSDP listener failed: {e}"))?,
        None => Vec::new(),
    };

    // Merge into one device list keyed by IP. SSDP goes in first (IP + hint
    // only); an mDNS sighting upgrades the entry with a hostname and becomes
    // the provenance, since mDNS names identity directly.
    const MAX_DEVICES: usize = 256;
    let mut devices: Vec<DiscoveredDevice> = Vec::new();
    let mut index_by_ip: HashMap<String, usize> = HashMap::new();

    for (addr, message) in &ssdp_messages {
        if !addr.is_ipv4() || devices.len() >= MAX_DEVICES {
            continue;
        }
        // A neighbour's own M-SEARCH broadcast says nothing about its identity
        // (no SERVER/LOCATION of its own); only advertisements are signals.
        if message.is_search_request() {
            continue;
        }
        let ip = addr.ip().to_string();
        // SERVER and LOCATION carry the human-readable hints ("Linux/4.9 UPnP…").
        let detail = message
            .header("SERVER")
            .or_else(|| message.header("LOCATION"))
            .map(str::to_string);
        match index_by_ip.get(&ip) {
            Some(idx) => {
                if devices[*idx].detail.is_none() {
                    devices[*idx].detail = detail;
                }
            }
            None => {
                index_by_ip.insert(ip.clone(), devices.len());
                devices.push(DiscoveredDevice {
                    ip,
                    hostname: None,
                    mac: None,
                    vendor: None,
                    source: "ssdp".to_string(),
                    detail,
                });
            }
        }
    }

    for (ip, hostname) in mdns::derive_hosts(&mdns_records) {
        if devices.len() >= MAX_DEVICES {
            break;
        }
        match index_by_ip.get(&ip) {
            Some(idx) => {
                devices[*idx].hostname = Some(hostname);
                devices[*idx].source = "mdns".to_string();
            }
            None => {
                index_by_ip.insert(ip.clone(), devices.len());
                devices.push(DiscoveredDevice {
                    ip,
                    hostname: Some(hostname),
                    mac: None,
                    vendor: None,
                    source: "mdns".to_string(),
                    detail: None,
                });
            }
        }
    }

    // ARP completes what multicast cannot see: MAC and OUI vendor.
    let arp = discovery::read_arp_macs();
    for device in &mut devices {
        if let Some(mac) = arp.get(&device.ip) {
            device.mac = Some(mac.clone());
            device.vendor = discovery::vendor_for_mac(mac).or(device.vendor.take());
        }
    }

    Ok(MulticastDiscoveryResult {
        devices,
        duration_ms: started.elapsed().as_millis() as u64,
    })
}

#[tauri::command]
fn get_snapshot_retention(app: AppHandle) -> usize {
    load_retention(&app)
}

#[tauri::command]
fn set_snapshot_retention(app: AppHandle, retention: usize) -> Result<usize, String> {
    let clamped = retention.clamp(snapshots::MIN_RETENTION, snapshots::MAX_RETENTION);
    write_text_atomic(&retention_path(&app), clamped.to_string().as_bytes())?;
    Ok(clamped)
}

#[tauri::command]
fn wake_on_lan(mac: String) -> Result<(), String> {
    discovery::send_wol(&mac)
}

#[cfg_attr(mobile, tauri::mobile_entry_point)]
pub fn run() {
    // Field diagnostics: crashes must leave a trail, not vanish — append the
    // panic site and message to a log beside any future GUI diagnostic dump.
    std::panic::set_hook(Box::new(|info| {
        use std::io::Write;
        let loc = info
            .location()
            .map(|l| format!("{}:{}:{}", l.file(), l.line(), l.column()))
            .unwrap_or_else(|| "?".to_string());
        let payload = match info.payload().downcast_ref::<&str>() {
            Some(s) => (*s).to_string(),
            None => match info.payload().downcast_ref::<String>() {
                Some(s) => s.clone(),
                None => "<non-text panic payload>".to_string(),
            },
        };
        let text = format!("[crash] {} at {}\n", loc, payload);
        eprint!("{text}");
        let path = std::env::temp_dir().join("network-scanner-ui-crash.log");
        if std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(&path)
            .and_then(|mut f| f.write_all(text.as_bytes()))
            .is_err()
        {
            eprintln!("crash-log write failed ({})", path.display());
        }
    }));

    // Pin the rustls crypto provider before any TLS probe can run. Feature
    // unification can leave aws-lc-rs compiled in alongside ring, and rustls'
    // automatic pick then PANICS (field crash log: rustls crypto/mod.rs on a
    // port-443 host). Ring is what Cargo.toml asks for — install it explicitly.
    // ring::default_provider is deprecated upstream (post-quantum note), but we
    // deliberately pin ring here for feature-unification stability; allow it.
    #[allow(deprecated)]
    rustls::crypto::ring::default_provider()
        .install_default()
        .expect("install rustls ring crypto provider");

    // Companion mode (issue #47): when launched as `network-scanner --scan …`
    // an OS-native scheduler owns the timing; run ONE headless scan and exit.
    match crate::companion::companion_args(std::env::args().skip(1)) {
        crate::companion::CompanionLaunch::Scan(args) => {
            let runtime = tokio::runtime::Builder::new_multi_thread()
                .enable_all()
                .build()
                .expect("tokio runtime for companion scan");
            match runtime.block_on(crate::companion::run_companion_entry(args)) {
                Ok(code) => std::process::exit(code),
                Err(error) => {
                    eprintln!("scan failed: {error}");
                    std::process::exit(1);
                }
            }
        }
        // Issue #75: malformed scheduler arguments must fail loudly with a
        // non-zero exit instead of silently starting the GUI.
        crate::companion::CompanionLaunch::Invalid(reason) => {
            eprintln!("companion: {reason}");
            std::process::exit(2);
        }
        crate::companion::CompanionLaunch::Gui => {}
    }
    tauri::Builder::default()
        .plugin(tauri_plugin_opener::init())
        // Issue #171: desktop alert notifications when running in the app.
        .plugin(tauri_plugin_notification::init())
        // #127: tauri-plugin-shell was registered but never used anywhere in
        // src — a dead attack surface. Registration and the Cargo dependency
        // are dropped (no capability referenced it either).
        .manage(ScanStateMutex::default())
        .invoke_handler(tauri::generate_handler![
            start_scan,
            stop_scan,
            get_saved_state,
            wake_on_lan,
            preflight_scan_profile,
            validate_scan_profile,
            // Issue #168: workload preview for the Advanced settings panel.
            preview_advanced_workload,
            save_snapshot,
            list_snapshots,
            load_snapshot,
            delete_snapshot,
            get_snapshot_retention,
            set_snapshot_retention,
            snapshot_device_timelines,
            discover_ipv6_prefixes,
            scan_ipv6_prefix,
            scan_ipv6_candidates,
            discover_multicast,
            fingerprint_host_cmd,
            scheduler_status,
            enable_scheduler,
            disable_scheduler,
            // #167 field ask: click an http/https port → hand the URL to the OS browser.
            open_http,
            // Issue #169: opt-in SNMP inventory (disabled until configured).
            snmp_get_settings,
            snmp_save_settings,
            snmp_query,
            // Issue #171: alert webhook delivery (JSON POST, secrets redacted).
            // Issue #209: URL in the OS credential store (webhook_url_save +
            // notify_webhook_stored); notify_webhook remains the fallback path.
            webhook::notify_webhook,
            webhook::webhook_url_save,
            webhook::notify_webhook_stored
        ])
        .run(tauri::generate_context!())
        .expect("error while running tauri application");
}

/// Run post-scan enrichment jobs through a bounded pool (#43).
///
/// At most `limit` jobs do work at once; the rest park on the semaphore.
/// While jobs run, `stopped` is polled every 50 ms: once it reports the scan
/// was cancelled, queued tasks are aborted instead of continuing (#122).
/// Results from cancelled or panicked jobs are dropped, so partial
/// enrichment failures never fail the scan.
async fn bounded_enrich<T, R: Send + 'static>(
    items: Vec<T>,
    limit: usize,
    stopped: impl Fn() -> bool,
    job: impl Fn(T, Arc<tokio::sync::Semaphore>) -> tokio::task::JoinHandle<R>,
) -> Vec<R> {
    let mut results = Vec::with_capacity(items.len());
    let gate = Arc::new(tokio::sync::Semaphore::new(limit.max(1)));
    let mut tasks = tokio::task::JoinSet::new();
    for item in items {
        tasks.spawn(job(item, Arc::clone(&gate)));
    }

    // A persistent interval, not a fresh sleep per iteration: frequent task
    // completions must not keep resetting the cancellation poll.
    let mut stop_tick = tokio::time::interval(Duration::from_millis(50));
    while !tasks.is_empty() {
        tokio::select! {
            joined = tasks.join_next() => {
                // Outer Ok: task finished without panicking; inner Ok: the
                // enrichment job itself produced a result. Anything else
                // (abort, crash) is dropped - enrichment is best-effort.
                if let Some(Ok(Ok(value))) = joined {
                    results.push(value);
                }
            },
            _ = stop_tick.tick() => {
                if stopped() {
                    // Abort, don't drain (#122): shutdown() would let every
                    // queued job — the ones parked on the semaphore — run to
                    // completion after Stop. Aborted tasks surface as Err and
                    // are dropped by the collect loops below; partial results
                    // survive.
                    tasks.abort_all();
                    break;
                }
            }
        }
    }
    // Collect anything that finished before the abort took effect.
    while let Some(joined) = tasks.join_next().await {
        if let Ok(Ok(value)) = joined {
            results.push(value);
        }
    }
    results
}

// ---- background scheduling commands (issue #70, remainder of #47) ----

const SCHEDULER_FILE: &str = "scheduler.json";
const BG_RESULT_FILE: &str = "bg_last_result.json";

#[derive(serde::Serialize, Clone, Debug)]
#[serde(rename_all = "camelCase")]
struct SchedulerStatus {
    /// True when the OS scheduler holds a registered task/unit/agent.
    registered: bool,
    /// Persisted schedule time ("HH:MM" local), when a config exists on
    /// disk — lets the UI show and edit the active slot instead of assuming
    /// one (issue #167). Null while no schedule is registered.
    time: Option<String>,
    next_run_unix: Option<u64>,
    last_result_unix: Option<u64>,
    last_host_count: Option<usize>,
    platform_note: String,
}

#[derive(serde::Serialize, serde::Deserialize, Clone, Debug)]
#[serde(rename_all = "camelCase")]
struct BgLastResult {
    ran_at_unix: u64,
    host_count: usize,
    subnet: String,
}

fn scheduler_file(app: &AppHandle) -> PathBuf {
    app.path()
        .app_data_dir()
        .unwrap_or_else(|_| std::env::current_dir().unwrap_or_default())
        .join(SCHEDULER_FILE)
}

fn bg_result_file(app: &AppHandle) -> PathBuf {
    app.path()
        .app_data_dir()
        .unwrap_or_else(|_| std::env::current_dir().unwrap_or_default())
        .join(BG_RESULT_FILE)
}

/// Pure next-slot math: first local HH:MM strictly after `now_ms`. The offset
/// is supplied by the caller so the function stays deterministic and testable.
fn next_daily_slot(hh: u8, mm: u8, now_ms: i64, offset_ms: i64) -> u64 {
    let day_len: i64 = 86_400_000;
    // Local midnight of today, then the slot within that day.
    let shifted = now_ms + offset_ms;
    let day_start = shifted.div_euclid(day_len) * day_len;
    let slot = day_start + hh as i64 * 3_600_000 + mm as i64 * 60_000;
    if slot > shifted {
        return (slot - offset_ms) as u64;
    }
    (slot + day_len - offset_ms) as u64
}

/// Local offset is not derivable from std alone without a time crate, so the
/// next-run estimate uses UTC midnight anchoring. Display-only: the OS owns
/// the actual cadence, so a few hours of drift in the label cannot misfire.
fn local_offset_seconds() -> i64 {
    0
}

/// Current unix seconds.
fn now_unix() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

fn read_bg_result(app: &AppHandle) -> Option<BgLastResult> {
    std::fs::read_to_string(bg_result_file(app))
        .ok()
        .and_then(|raw| serde_json::from_str::<BgLastResult>(&raw).ok())
}

/// Currently registered local time, if a registration file exists.
fn config_time_of(app: &AppHandle) -> Option<(u8, u8)> {
    std::fs::read_to_string(scheduler_file(app))
        .ok()
        .and_then(|raw| serde_json::from_str::<scheduler::SchedulerConfig>(&raw).ok())
        .and_then(|c| scheduler::parse_time(&c.time).ok())
}

/// Where the installed binary lives (companion invocation target). Inside a
/// bundle the GUI exe doubles as the companion (arg-parsing at startup); on
/// Linux dev builds current_exe is the cargo binary — same semantics.
fn companion_exe() -> String {
    std::env::current_exe()
        .map(|p| p.display().to_string())
        .unwrap_or_else(|_| "network-scanner".to_string())
}

/// Status probe for the toggle UI. Local state files plus (on macOS only) one
/// `launchctl print` query so `registered` reflects the agent's real state (#74).
#[tauri::command]
async fn scheduler_status(app: AppHandle) -> Result<SchedulerStatus, String> {
    let config: Option<scheduler::SchedulerConfig> = std::fs::read_to_string(scheduler_file(&app))
        .ok()
        .and_then(|raw| serde_json::from_str::<scheduler::SchedulerConfig>(&raw).ok());
    let bg = read_bg_result(&app);
    let next = config.as_ref().and_then(|c| {
        scheduler::parse_time(&c.time).ok().map(|(hh, mm)| {
            next_daily_slot(hh, mm, now_unix() as i64, local_offset_seconds() * 1000)
        })
    });
    let note = if cfg!(target_os = "macos") {
        "macOS LaunchAgents run while you are logged in; scans fire even with the window closed."
            .to_string()
    } else if cfg!(target_os = "windows") {
        "Task Scheduler runs scans even with the window closed; the laptop must be awake."
            .to_string()
    } else {
        "systemd user timers need a lingering session; without it scans only fire while logged in."
            .to_string()
    };
    // #74: `registered` reflects the platform scheduler's actual state, not
    // mere file existence. On macOS launchd is queried directly via
    // `launchctl print`; a registration whose bootstrap failed reports as
    // unregistered instead of "registered forever". Linux/Windows keep the
    // registration-file semantics (their register/unregister already surface
    // errors), so the cfg keeps those paths untouched.
    // Issue #167: capture the persisted time before `config` is consumed by
    // the platform check below.
    let saved_time = config.as_ref().map(|c| c.time.clone());
    #[cfg(target_os = "macos")]
    let registered = if config.is_some() {
        // #127: uid resolution failure surfaces instead of silently probing
        // the gui/0 (root) launchd domain and reporting wrong state.
        let uid = libc_getuid()?;
        launchd_is_registered(uid).await?
    } else {
        false
    };
    #[cfg(not(target_os = "macos"))]
    let registered = config.is_some();
    Ok(SchedulerStatus {
        registered,
        time: saved_time,
        next_run_unix: next,
        last_result_unix: bg.as_ref().map(|r| r.ran_at_unix),
        last_host_count: bg.as_ref().map(|r| r.host_count),
        platform_note: note,
    })
}

/// Enable background scheduling: validate the config, write the registration
/// file, then register with the platform scheduler (pure generators in
/// ./scheduler; the command layer spawns launchctl/systemctl/schtasks here).
/// Registration failure rolls the file back so status never lies.
#[tauri::command]
async fn enable_scheduler(app: AppHandle, config_json: String) -> Result<SchedulerStatus, String> {
    let config: scheduler::SchedulerConfig =
        serde_json::from_str(&config_json).map_err(|e| format!("Invalid scheduler JSON: {e}"))?;
    let (hh, mm) = scheduler::parse_time(&config.time)?;
    crate::validate_ports(config.ports.clone())?;
    let args = scheduler::companion_args_for(&config)?;
    let invocation = scheduler::CompanionInvocation {
        exe: companion_exe(),
        args,
    };

    let dir = app.path().app_data_dir().map_err(|e| e.to_string())?;
    std::fs::create_dir_all(&dir).map_err(|e| e.to_string())?;

    // Idempotent refresh (#70): when an entry already exists at the same local
    // time, keep it untouched instead of churn-ing the OS registration.
    // #74: on macOS the file alone is not proof of registration, so the
    // launchd state decides; a missing/broken agent re-registers even when
    // the requested time is unchanged. Linux/Windows keep #70 semantics.
    let existing: Option<(u8, u8)> = config_time_of(&app);
    #[cfg(not(target_os = "macos"))]
    let need_register = scheduler::should_refresh_registration(existing, (hh, mm));
    #[cfg(target_os = "macos")]
    let need_register = {
        let uid = libc_getuid()?;
        !launchd_is_registered(uid).await?
            || scheduler::should_refresh_registration(existing, (hh, mm))
    };
    if need_register {
        register_with_platform(&invocation, hh, mm).await?;
    }
    std::fs::write(
        scheduler_file(&app),
        serde_json::to_string(&config).map_err(|e| e.to_string())?,
    )
    .map_err(|e| e.to_string())?;
    scheduler_status(app).await
}

/// Open a URL in the user's default browser via tauri-plugin-opener. The port
/// is validated (numeric, 1..=65535) and only http/https are accepted; any
/// other scheme is refused rather than handed to the OS. (#167 field ask.)
#[tauri::command]
fn open_http(app: tauri::AppHandle, host: String, port: u16) -> Result<(), String> {
    if !(1..=65535).contains(&port) {
        return Err(format!("invalid port: {port}"));
    }
    let url = format!("http://{host}:{port}");
    use tauri_plugin_opener::OpenerExt;
    app.opener()
        .open_url(url, None::<&str>)
        .map_err(|e| e.to_string())?;
    Ok(())
}

/// Disable: unregister from the platform and drop the registration file.
/// Unregistration failure is surfaced (#74) — a still-loaded agent must not
/// be reported as disabled. Local file cleanup stays best-effort.
#[tauri::command]
async fn disable_scheduler(app: AppHandle) -> Result<SchedulerStatus, String> {
    unregister_from_platform().await?;
    let _ = std::fs::remove_file(scheduler_file(&app));
    scheduler_status(app).await
}

/// Platform dispatch shared by enable/disable. Each branch is cfg-gated so CI
/// compiles exactly one; unknown platforms get an explicit refusal message.
#[cfg(target_os = "macos")]
async fn register_with_platform(
    inv: &scheduler::CompanionInvocation,
    hh: u8,
    mm: u8,
) -> Result<(), String> {
    let home = dirs_home().map_err(|e| e.to_string())?;
    let agents = home.join("Library").join("LaunchAgents");
    std::fs::create_dir_all(&agents).map_err(|e| e.to_string())?;
    let plist_path = agents.join(format!("{}.plist", scheduler::LAUNCHD_LABEL));
    std::fs::write(&plist_path, scheduler::launchd_plist(inv, hh, mm))
        .map_err(|e| e.to_string())?;
    let uid = libc_getuid()?;
    let _ = spawn_ok(&scheduler::launchctl_bootout_cmd(uid)).await; // best-effort unload of previous
    // #74: bootstrap failure must reach the caller — swallowing it made a
    // failed registration look registered forever.
    spawn_ok(&scheduler::launchctl_bootstrap_cmd(uid, &plist_path)).await?;
    Ok(())
}

/// #74: registration state straight from launchd. `launchctl print gui/<uid>/<label>`
/// exits 0 only for a loaded agent; a spawn failure is an error the caller
/// propagates, a non-zero exit means "not registered".
#[cfg(target_os = "macos")]
async fn launchd_is_registered(uid: u32) -> Result<bool, String> {
    let cmd = scheduler::launchctl_print_cmd(uid);
    let mut command = crate::discovery::hide_console(std::process::Command::new(&cmd[0]));
    command.args(&cmd[1..]);
    let out = tokio::task::spawn_blocking(move || command.output())
        .await
        .map_err(|e| e.to_string())?
        .map_err(|e| format!("{} could not run: {}", cmd[0], e))?;
    Ok(scheduler::launchd_registered(out.status.code()))
}

#[cfg(target_os = "macos")]
async fn unregister_from_platform() -> Result<(), String> {
    let home = dirs_home().map_err(|e| e.to_string())?;
    let plist_path = home
        .join("Library")
        .join("LaunchAgents")
        .join(format!("{}.plist", scheduler::LAUNCHD_LABEL));
    let uid = libc_getuid()?;
    // #74: only a genuinely loaded agent needs unloading; bootout of an
    // absent agent fails harmlessly, but real failures propagate so disable
    // never reports success on a still-loaded agent.
    if launchd_is_registered(uid).await? {
        spawn_ok(&scheduler::launchctl_bootout_cmd(uid)).await?;
    }
    let _ = std::fs::remove_file(plist_path);
    Ok(())
}

#[cfg(target_os = "linux")]
async fn register_with_platform(
    inv: &scheduler::CompanionInvocation,
    hh: u8,
    mm: u8,
) -> Result<(), String> {
    let home = dirs_home().map_err(|e| e.to_string())?;
    let user_dir = home.join(".config").join("systemd").join("user");
    std::fs::create_dir_all(&user_dir).map_err(|e| e.to_string())?;
    std::fs::write(
        user_dir.join(scheduler::SYSTEMD_SERVICE_UNIT),
        scheduler::systemd_service_unit(inv)?,
    )
    .map_err(|e| e.to_string())?;
    std::fs::write(
        user_dir.join(scheduler::SYSTEMD_TIMER_UNIT),
        scheduler::systemd_timer_unit(hh, mm),
    )
    .map_err(|e| e.to_string())?;
    spawn_ok(&scheduler::systemctl_cmd(&["daemon-reload"])).await?;
    spawn_ok(&scheduler::systemctl_cmd(&[
        "enable",
        scheduler::SYSTEMD_TIMER_UNIT,
    ]))
    .await?;
    Ok(())
}

#[cfg(target_os = "linux")]
async fn unregister_from_platform() -> Result<(), String> {
    let home = dirs_home().map_err(|e| e.to_string())?;
    let user_dir = home.join(".config").join("systemd").join("user");
    // #127: mirror macOS behaviour — platform-operation failures reach the
    // caller instead of being swallowed with `let _ =`, so a timer that
    // failed to disable is never reported as disabled. Local file cleanup
    // stays best-effort but is logged, not silent.
    spawn_ok(&scheduler::systemctl_cmd(&[
        "disable",
        "--now",
        scheduler::SYSTEMD_TIMER_UNIT,
    ]))
    .await?;
    for unit in [
        scheduler::SYSTEMD_SERVICE_UNIT,
        scheduler::SYSTEMD_TIMER_UNIT,
    ] {
        match std::fs::remove_file(user_dir.join(unit)) {
            Ok(_) => {}
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => eprintln!("scheduler: could not remove {unit}: {e}"),
        }
    }
    spawn_ok(&scheduler::systemctl_cmd(&["daemon-reload"])).await?;
    Ok(())
}

#[cfg(target_os = "windows")]
async fn register_with_platform(
    inv: &scheduler::CompanionInvocation,
    hh: u8,
    mm: u8,
) -> Result<(), String> {
    let cmd = scheduler::schtasks_create_cmd(inv, hh, mm)?;
    spawn_ok(&cmd).await
}

#[cfg(target_os = "windows")]
async fn unregister_from_platform() -> Result<(), String> {
    spawn_ok(&scheduler::schtasks_delete_cmd()).await
}

#[cfg(not(any(target_os = "macos", target_os = "linux", target_os = "windows")))]
async fn register_with_platform(
    _inv: &scheduler::CompanionInvocation,
    _hh: u8,
    _mm: u8,
) -> Result<(), String> {
    Err("Background scheduling is not supported on this platform".to_string())
}

#[cfg(not(any(target_os = "macos", target_os = "linux", target_os = "windows")))]
async fn unregister_from_platform() -> Result<(), String> {
    Err("Background scheduling is not supported on this platform".to_string())
}

fn dirs_home() -> Result<std::path::PathBuf, String> {
    std::env::var("HOME")
        .or_else(|_| std::env::var("USERPROFILE"))
        .map(std::path::PathBuf::from)
        .map_err(|_| "Could not resolve the user's home directory".to_string())
}

/// #127: resolve the current uid by parsing `id -u`. This was previously
/// marked `unsafe` while containing no unsafe code at all (misleading), and
/// fell back to `unwrap_or(0)` when `id -u` failed or its output was
/// unparseable — so launchd domain checks (`gui/<uid>/...`) silently probed
/// uid 0 (root) and reported wrong registration state. Errors now propagate
/// to callers instead of fabricating a uid.
#[cfg(target_os = "macos")]
fn libc_getuid() -> Result<u32, String> {
    let out = std::process::Command::new("id")
        .arg("-u")
        .output()
        .map_err(|e| format!("could not run `id -u`: {e}"))?;
    if !out.status.success() {
        return Err(format!(
            "`id -u` exited non-zero: {}",
            String::from_utf8_lossy(&out.stderr).trim()
        ));
    }
    let stdout = String::from_utf8(out.stdout)
        .map_err(|e| format!("`id -u` output was not valid UTF-8: {e}"))?;
    stdout
        .trim()
        .parse::<u32>()
        .map_err(|_| format!("`id -u` produced unparseable uid: {:?}", stdout.trim()))
}

/// Spawn a completed Command and surface stderr on failure. Commands are
/// fire-and-forget from the async context; blocking_worker keeps the executor
/// free while schtasks/launchctl/systemctl finish.
async fn spawn_ok(cmd: &[String]) -> Result<(), String> {
    if cmd.is_empty() {
        return Err("empty command".to_string());
    }
    let mut command = crate::discovery::hide_console(std::process::Command::new(&cmd[0]));
    command.args(&cmd[1..]);
    let out = tokio::task::spawn_blocking(move || command.output())
        .await
        .map_err(|e| e.to_string())?
        .map_err(|e| format!("{} could not run: {}", cmd[0], e))?;
    if !out.status.success() {
        let stderr = String::from_utf8_lossy(&out.stderr).trim().to_string();
        return Err(format!(
            "{} failed: {}",
            cmd[0],
            if stderr.is_empty() {
                format!("exit {}", out.status)
            } else {
                stderr
            }
        ));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};

    #[tokio::test]
    async fn bounded_enrich_never_exceeds_the_configured_limit() {
        // Maximum-size profile scale: 4,096 hosts, all "responding".
        let inflight = Arc::new(AtomicUsize::new(0));
        let peak = Arc::new(AtomicUsize::new(0));
        let items: Vec<usize> = (0..4096).collect();
        let results = bounded_enrich(
            items,
            MAX_DNS_ENRICHMENT,
            || false,
            |n, gate| {
                let inflight = Arc::clone(&inflight);
                let peak = Arc::clone(&peak);
                tokio::spawn(async move {
                    let Ok(_permit) = gate.acquire().await else {
                        return n;
                    };
                    let now = inflight.fetch_add(1, Ordering::Relaxed) + 1;
                    peak.fetch_max(now, Ordering::Relaxed);
                    tokio::time::sleep(Duration::from_millis(1)).await;
                    inflight.fetch_sub(1, Ordering::Relaxed);
                    n
                })
            },
        )
        .await;
        assert_eq!(results.len(), 4096);
        assert!(peak.load(Ordering::Relaxed) <= MAX_DNS_ENRICHMENT);
    }

    #[tokio::test]
    async fn bounded_enrich_stops_queued_work_after_cancellation() {
        let started = Arc::new(AtomicUsize::new(0));
        let results = bounded_enrich(
            (0..200).collect::<Vec<_>>(),
            4,
            || started.load(Ordering::Relaxed) >= 8,
            |n, gate| {
                let started = Arc::clone(&started);
                tokio::spawn(async move {
                    let Ok(_permit) = gate.acquire().await else {
                        return n;
                    };
                    started.fetch_add(1, Ordering::Relaxed);
                    tokio::time::sleep(Duration::from_millis(5)).await;
                    n
                })
            },
        )
        .await;
        assert!(
            results.len() < 200,
            "queued work continued after cancellation"
        );
    }

    #[tokio::test]
    async fn bounded_enrich_drops_failed_jobs_without_failing_the_scan() {
        let results = bounded_enrich(
            vec![1u8, 2, 3],
            2,
            || false,
            |n, gate| {
                tokio::spawn(async move {
                    let Ok(_permit) = gate.acquire().await else {
                        return 0u8;
                    };
                    if n == 2 {
                        panic!("simulated enrichment crash");
                    }
                    n
                })
            },
        )
        .await;
        let mut sorted = results;
        sorted.sort();
        assert_eq!(sorted, vec![1, 3]);
    }
    #[test]
    fn scan_limits_apply_defaults_and_reject_out_of_range_values() {
        assert_eq!(
            validate_scan_limits(None, None).unwrap(),
            (150, MAX_CONCURRENT_HOSTS)
        );
        assert_eq!(
            validate_scan_limits(Some(300), Some(12)).unwrap(),
            (300, 12)
        );
        assert!(validate_scan_limits(Some(49), Some(12)).is_err());
        assert!(validate_scan_limits(Some(10_001), Some(12)).is_err());
        assert!(validate_scan_limits(Some(300), Some(0)).is_err());
        assert!(validate_scan_limits(Some(300), Some(profiles::MAX_CONCURRENCY + 1)).is_err());
    }

    #[test]
    fn state_migration_adopts_legacy_file() {
        let dir = std::env::temp_dir().join(format!("nsr-state-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let primary = dir.join("nested").join(STATE_FILE);
        let legacy = dir.join(STATE_FILE);
        std::fs::write(
            &legacy,
            r#"{"192.168.1.1": {"open_ports": [80], "services": {}}}"#,
        )
        .unwrap();

        // No primary yet: the legacy file is adopted and read.
        let state = read_state_with_migration(&primary, &legacy).unwrap();
        assert_eq!(state.len(), 1);
        assert!(state.contains_key("192.168.1.1"));
        assert!(
            primary.exists(),
            "migration should have written the primary file"
        );

        // Both exist: primary wins.
        std::fs::write(&legacy, "{}").unwrap();
        std::fs::write(
            &primary,
            r#"{"10.0.0.1": {"open_ports": [], "services": {}}}"#,
        )
        .unwrap();
        let state = read_state_with_migration(&primary, &legacy).unwrap();
        assert!(!state.contains_key("10.0.0.9"));
        assert!(state.contains_key("10.0.0.1"));

        // Neither exists: empty map, no error.
        let _ = std::fs::remove_dir_all(&dir);
        let state = read_state_with_migration(&primary, &legacy).unwrap();
        assert!(state.is_empty());
    }

    #[test]
    fn corrupt_state_file_is_reported_not_silently_emptied() {
        // Regression for issue #127 item 4: the old unwrap_or_default() turned
        // a corrupt state file into an empty map with no signal, so the UI
        // showed "no hosts" and the next scan overwrote the damaged history.
        let dir = std::env::temp_dir().join(format!("nsr-state-corrupt-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let primary = dir.join(STATE_FILE);
        let legacy_missing = dir.join("absent-legacy.json");
        std::fs::write(&primary, "{ this is not json").unwrap();

        let err = read_state_with_migration(&primary, &legacy_missing).unwrap_err();
        assert!(err.contains("corrupt"), "error must name corruption: {err}");

        // A genuinely empty-but-valid file remains an empty map — distinct
        // from corruption.
        std::fs::write(&primary, "{}").unwrap();
        let state = read_state_with_migration(&primary, &legacy_missing).unwrap();
        assert!(state.is_empty());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[cfg(unix)]
    #[test]
    fn state_temp_writer_does_not_follow_or_remove_existing_symlink() {
        use std::os::unix::fs::symlink;

        let dir = tempfile::tempdir().unwrap();
        let sentinel = dir.path().join("sentinel");
        let temp = dir.path().join("state.tmp");
        std::fs::write(&sentinel, b"preserve").unwrap();
        symlink(&sentinel, &temp).unwrap();

        assert!(write_state_temp_exclusive(&temp, b"replacement").is_err());
        assert_eq!(std::fs::read(&sentinel).unwrap(), b"preserve");
        assert!(
            std::fs::symlink_metadata(&temp)
                .unwrap()
                .file_type()
                .is_symlink()
        );
    }

    #[test]
    fn write_text_atomic_replaces_target_and_leaves_no_temp() {
        // Issue #159: whole-or-absent persistence. The saved JSON is either
        // fully written or untouched; the temp sidecar never lingers.
        let dir = std::env::temp_dir().join(format!("nsr-atomic-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("network_state.json");

        write_text_atomic(&path, br#"{"10.0.0.1":{"open_ports":[80],"services":{}}}"#).unwrap();
        let parsed: HashMap<String, HostInfo> =
            serde_json::from_str(&std::fs::read_to_string(&path).unwrap()).unwrap();
        assert!(parsed.contains_key("10.0.0.1"));

        // Second write replaces cleanly; temp must be renamed away.
        write_text_atomic(&path, b"{}").unwrap();
        assert_eq!(std::fs::read_to_string(&path).unwrap(), "{}");
        let leftover_temps: Vec<_> = std::fs::read_dir(&dir)
            .unwrap()
            .filter_map(Result::ok)
            .filter(|entry| entry.file_name().to_string_lossy().ends_with(".tmp"))
            .collect();
        assert!(leftover_temps.is_empty());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn busy_gate_refuses_when_either_scan_phase_is_active() {
        // Regression test for issue #73: IPv4 start_scan used to check only
        // is_scanning, so it could start mid-IPv6 sweep and both scans
        // corrupted the shared should_stop flag.
        // Idle state: a new scan is allowed.
        let mut idle = ScanState::default();
        assert!(refuse_if_busy(&mut idle).is_ok());

        // IPv6 sweep active: an IPv4 start must refuse (was the bug).
        let mut ipv6_active = ScanState {
            is_scanning: false,
            ipv6_scanning: true,
            should_stop: false,
            user_stopped: false,
        };
        assert!(refuse_if_busy(&mut ipv6_active).is_err());
        assert!(
            ipv6_active.ipv6_scanning && !ipv6_active.is_scanning,
            "refusal must not mutate scan state"
        );

        // IPv4 active: an IPv6 start must refuse too (symmetric gate).
        let mut ipv4_active = ScanState {
            is_scanning: true,
            ipv6_scanning: false,
            should_stop: false,
            user_stopped: false,
        };
        assert!(refuse_if_busy(&mut ipv4_active).is_err());
        assert!(ipv4_active.is_scanning);

        // Both phases somehow active: still refuses.
        let mut both = ScanState {
            is_scanning: true,
            ipv6_scanning: true,
            should_stop: true,
            user_stopped: false,
        };
        assert!(refuse_if_busy(&mut both).is_err());
    }

    #[test]
    fn write_private_atomic_round_trip_and_permissions() {
        // #199: settings file (may hold the community) is written atomically
        // with restrictive permissions on Unix.
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("snmp-settings.json");
        write_private_atomic(&path, b"{\"community\":\"secret\"}").unwrap();
        assert_eq!(
            std::fs::read_to_string(&path).unwrap(),
            "{\"community\":\"secret\"}"
        );
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&path).unwrap().permissions().mode();
            assert_eq!(
                mode & 0o777,
                0o600,
                "settings file must not be group/world readable"
            );
        }
        // No temp litter left behind.
        let entries: Vec<_> = std::fs::read_dir(dir.path()).unwrap().collect();
        assert_eq!(entries.len(), 1);
    }

    #[test]
    fn write_private_atomic_failure_keeps_previous_settings() {
        // A failed save must not truncate or litter (#199). Renaming over an
        // existing directory fails on every platform, exercising the failure
        // path without Unix-specific error kinds.
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("snmp-settings.json");
        std::fs::create_dir(&path).unwrap();
        assert!(write_private_atomic(&path, b"new-content").is_err());
        // The pre-existing target is untouched.
        assert!(path.is_dir());
        // Temp file cleaned up after the failure.
        let tmp_litter: Vec<_> = std::fs::read_dir(dir.path())
            .unwrap()
            .filter_map(|e| e.ok())
            .filter(|e| e.file_name().to_string_lossy().contains(".tmp-"))
            .collect();
        assert!(tmp_litter.is_empty());
    }

    // ---- keyring community placement (#199) --------------------------------

    struct FakeStore {
        available: bool,
        secret: Option<String>,
    }

    impl snmp::SecretBackend for FakeStore {
        fn read(&self) -> Option<String> {
            if self.available {
                self.secret.clone()
            } else {
                None
            }
        }
        fn write(&self, _secret: &str) -> Result<(), String> {
            if self.available {
                Ok(())
            } else {
                Err("store unavailable".to_string())
            }
        }
        fn delete(&self) -> Result<(), String> {
            if self.available {
                Ok(())
            } else {
                Err("store unavailable".to_string())
            }
        }
    }

    fn fake_store(available: bool) -> FakeStore {
        FakeStore {
            available,
            secret: None,
        }
    }

    #[test]
    fn place_community_migrates_to_keyring_and_json_holds_no_plaintext() {
        let mut settings = snmp::SnmpSettings {
            enabled: true,
            community: Some("secret-community".into()),
            ..Default::default()
        };
        snmp::place_community(&fake_store(true), &mut settings);
        assert!(settings.community.is_none());
        assert!(settings.community_in_keyring);
        // The persisted JSON must not contain the credential (#199 test req).
        let json = serde_json::to_string(&settings).unwrap();
        assert!(!json.contains("secret-community"));
        assert!(json.contains("\"community_in_keyring\":true"));
    }

    #[test]
    fn place_community_falls_back_to_restricted_file_when_store_unavailable() {
        let mut settings = snmp::SnmpSettings {
            enabled: true,
            community: Some("secret-community".into()),
            ..Default::default()
        };
        snmp::place_community(&fake_store(false), &mut settings);
        // Fail-open into the hardened 0600 file path, never into CWD.
        assert_eq!(settings.community.as_deref(), Some("secret-community"));
        assert!(!settings.community_in_keyring);
    }

    #[test]
    fn place_community_clear_removes_stored_credential() {
        let mut settings = snmp::SnmpSettings {
            enabled: true,
            community: None,
            community_in_keyring: true,
            ..Default::default()
        };
        snmp::place_community(&fake_store(true), &mut settings);
        assert!(!settings.community_in_keyring);
        assert!(settings.community.is_none());
    }

    #[test]
    fn resolve_community_reads_keyring_when_flagged() {
        let store = FakeStore {
            available: true,
            secret: Some("from-store".into()),
        };
        let flagged = snmp::SnmpSettings {
            community_in_keyring: true,
            ..Default::default()
        };
        assert_eq!(
            snmp::resolve_community(&store, &flagged).as_deref(),
            Some("from-store")
        );
        // Unflagged settings resolve from the file field only.
        let plain = snmp::SnmpSettings {
            community: Some("from-file".into()),
            ..Default::default()
        };
        assert_eq!(
            snmp::resolve_community(&store, &plain).as_deref(),
            Some("from-file")
        );
    }
}
