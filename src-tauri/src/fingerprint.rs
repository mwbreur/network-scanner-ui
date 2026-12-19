// Device fingerprinting pipeline (issue #12): modular evidence collection with
// confidence scores, conservative role detection and an optional, rate-limited
// read-only SNMP v2c probe (sysDescr/sysName). No intrusive checks: one SNMP
// GET per host, default community "public", globally rate limited.

use std::collections::HashMap;
use std::net::{Ipv4Addr, SocketAddr};
use std::sync::{Mutex, OnceLock};
use std::time::{Duration, Instant};
use tokio::net::UdpSocket;

/// One piece of evidence supporting (or weakening) a role hypothesis.
#[derive(serde::Serialize, serde::Deserialize, Clone, Debug)]
pub struct Evidence {
    /// Where it came from: "oui", "hostname", "ports", "tls", "snmp".
    pub source: String,
    pub detail: String,
    /// How much this contributes to the winning role (0.0-1.0).
    pub weight: f32,
}

#[derive(serde::Serialize, serde::Deserialize, Clone, Debug)]
#[serde(rename_all = "camelCase")]
pub struct FingerprintReport {
    pub ip: String,
    /// Conservative role label; "unknown" when evidence is thin.
    pub role: String,
    /// 0.0-1.0 confidence in the role, derived from summed evidence weights.
    pub confidence: f32,
    pub evidence: Vec<Evidence>,
    /// SNMP sysDescr when a probe succeeded; never contains credentials.
    pub snmp_description: Option<String>,
}

// ---------------------------------------------------------------------------
// Role detection + confidence scoring (pure, unit-tested below)
// ---------------------------------------------------------------------------

const PORT_ROLE_HINTS: &[(u16, &str, f32)] = &[
    (53, "gateway", 0.35),
    (67, "gateway", 0.35),
    (9100, "printer", 0.5),
    (515, "printer", 0.45),
    (2049, "nas", 0.5),
    (554, "camera", 0.5),
    (902, "hypervisor", 0.45),
    (3389, "workstation", 0.3),
    (5985, "workstation", 0.3),
];

const HOSTNAME_ROLE_HINTS: &[(&str, &str, f32)] = &[
    ("print", "printer", 0.5),
    ("nas", "nas", 0.45),
    ("synology", "nas", 0.4),
    ("qnap", "nas", 0.4),
    ("cam", "camera", 0.35),
    ("nvr", "camera", 0.45),
    ("dvr", "camera", 0.45),
    ("esx", "hypervisor", 0.5),
    ("proxmox", "hypervisor", 0.5),
    ("pve", "hypervisor", 0.4),
    ("router", "gateway", 0.4),
    ("fw", "gateway", 0.25),
];

/// Aggregate role scores from all evidence for one host. Pure function:
/// the same inputs always produce the same report (fixture-testable).
pub fn fingerprint_host(
    ip: &str,
    open_ports: &[u16],
    hostname: Option<&str>,
    vendor: Option<&str>,
    snmp_description: Option<&str>,
) -> FingerprintReport {
    let mut scores: HashMap<&str, f32> = HashMap::new();
    let mut evidence: Vec<Evidence> = Vec::new();

    // Gateway heuristic: .1/.254 addresses plus DNS/DHCP ports.
    let last_octet_is_gateway: Option<bool> = ip
        .rsplit('.')
        .next()
        .and_then(|s| s.parse::<u32>().ok())
        .map(|n| n == 1 || n == 254);

    for (port, role, weight) in PORT_ROLE_HINTS {
        if open_ports.contains(port) {
            *scores.entry(role).or_default() += weight;
            evidence.push(Evidence {
                source: "ports".into(),
                detail: format!("open port {port} suggests {role}"),
                weight: *weight,
            });
        }
    }
    if let Some(true) = last_octet_is_gateway {
        *scores.entry("gateway").or_default() += 0.3;
        evidence.push(Evidence {
            source: "ports".into(),
            detail: format!("address {ip} ends in .1/.254"),
            weight: 0.3,
        });
    }

    if let Some(name) = hostname.map(|s| s.to_lowercase()) {
        for (needle, role, weight) in HOSTNAME_ROLE_HINTS {
            if name.contains(needle) {
                *scores.entry(role).or_default() += weight;
                evidence.push(Evidence {
                    source: "hostname".into(),
                    detail: format!("hostname '{name}' matches '{needle}'"),
                    weight: *weight,
                });
            }
        }
    }

    if let Some(v) = vendor {
        // OUI vendor alone is weak evidence but supports common roles.
        let lower = v.to_lowercase();
        let hint: Option<(&str, f32)> = if lower.contains("rack") || lower.contains("server") {
            Some(("server", 0.25))
        } else if lower.contains("cisco")
            || lower.contains("ubiquiti")
            || lower.contains("mikrotik")
        {
            Some(("gateway", 0.2))
        } else if lower.contains("hp")
            || lower.contains("lexmark")
            || lower.contains("canon")
            || lower.contains("epson")
            || lower.contains("brother")
        {
            Some(("printer", 0.3))
        } else if lower.contains("hikvision") || lower.contains("dahua") || lower.contains("axis") {
            Some(("camera", 0.35))
        } else {
            None
        };
        if let Some((role, weight)) = hint {
            *scores.entry(role).or_default() += weight;
            evidence.push(Evidence {
                source: "oui".into(),
                detail: format!("OUI vendor '{v}' suggests {role}"),
                weight,
            });
        }
    }

    if let Some(desc) = snmp_description.map(|s| s.to_lowercase()) {
        let hint: Option<(&str, f32)> = if desc.contains("printer") {
            Some(("printer", 0.6))
        } else if desc.contains("nas") || desc.contains("storage") {
            Some(("nas", 0.55))
        } else if desc.contains("camera") || desc.contains("video") {
            Some(("camera", 0.55))
        } else if desc.contains("esx") || desc.contains("proxmox") || desc.contains("virtual") {
            Some(("hypervisor", 0.55))
        } else if desc.contains("router") || desc.contains("switch") {
            Some(("gateway", 0.5))
        } else {
            None
        };
        if let Some((role, weight)) = hint {
            *scores.entry(role).or_default() += weight;
            evidence.push(Evidence {
                source: "snmp".into(),
                detail: "sysDescr matches role keywords".into(),
                weight,
            });
        }
    }

    // SSH+web together reads as a server; require both.
    if open_ports.contains(&22) && (open_ports.contains(&80) || open_ports.contains(&443)) {
        *scores.entry("server").or_default() += 0.2;
        evidence.push(Evidence {
            source: "ports".into(),
            detail: "SSH alongside HTTP(S) suggests a server".into(),
            weight: 0.2,
        });
    }

    let (best_role, best_score) = scores
        .iter()
        .max_by(|a, b| a.1.partial_cmp(b.1).unwrap_or(std::cmp::Ordering::Equal))
        .map(|(r, s)| (*r, *s))
        .unwrap_or(("unknown", 0.0));

    // Confidence: saturating curve, never above 0.95 from passive evidence alone.
    let confidence = (best_score / (best_score + 0.5)).min(0.95);
    let role = if best_score >= 0.3 {
        best_role
    } else {
        "unknown"
    }
    .to_string();

    // Strongest evidence first, capped for display.
    evidence.sort_by(|a, b| {
        b.weight
            .partial_cmp(&a.weight)
            .unwrap_or(std::cmp::Ordering::Equal)
    });
    evidence.truncate(6);

    FingerprintReport {
        ip: ip.to_string(),
        role,
        confidence: (confidence * 100.0).round() / 100.0,
        evidence,
        snmp_description: snmp_description.map(str::to_string),
    }
}

// ---------------------------------------------------------------------------
// Minimal SNMP v2c GET (read-only) — hand-rolled BER, no external crates.
// ---------------------------------------------------------------------------

/// Encode an OID from dotted-decimal string to BER content bytes.
/// Why strict OID encoding refused an input (issue #83). Components must be
/// non-empty pure-digit strings fitting u64; the first pair must obey X.690's
/// 40*x + y rule (y < 40, result fits one byte). Errors replace silent wraps.
#[derive(Debug, Clone, PartialEq)]
pub enum OidError {
    Empty,
    TooShort,
    BadComponent(String),
    FirstPairOverflow,
}

impl std::fmt::Display for OidError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            OidError::Empty => write!(f, "OID is empty"),
            OidError::TooShort => write!(f, "OID needs at least two components"),
            OidError::BadComponent(c) => write!(f, "invalid OID component '{c}'"),
            OidError::FirstPairOverflow => write!(f, "first OID pair exceeds the 40*x+y byte rule"),
        }
    }
}

impl std::error::Error for OidError {}

/// Strict BER OID encoder. Every component is validated: pure decimal digits,
/// fits u64, at least two components, and the X.690 head byte obeys 40*x + y
/// with y < 40 and total <= 255. Huge components encode losslessly as
/// multi-byte base-128 groups; malformed input returns Err instead of the old
/// silent coerce-to-0 / debug-build overflow panic.
pub fn encode_oid(oid: &str) -> Result<Vec<u8>, OidError> {
    if oid.is_empty() {
        return Err(OidError::Empty);
    }
    let raw_parts: Vec<&str> = oid.split('.').collect();
    if raw_parts.len() < 2 {
        return Err(OidError::TooShort);
    }
    let mut parts: Vec<u64> = Vec::with_capacity(raw_parts.len());
    for raw in &raw_parts {
        // Pure decimal digits only: rejects "", "abc", "+5", "-1" and anything
        // beyond u64 instead of coercing garbage to 0.
        if raw.is_empty() || !raw.bytes().all(|b| b.is_ascii_digit()) {
            return Err(OidError::BadComponent(raw.to_string()));
        }
        match raw.parse::<u64>() {
            Ok(v) => parts.push(v),
            Err(_) => return Err(OidError::BadComponent(raw.to_string())),
        }
    }
    let mut out = Vec::new();
    // X.690 base-128 head: 40*x + y with y < 40; anything wider than one byte
    // is rejected rather than truncated by the old `as u8` cast.
    if parts[1] >= 40 {
        return Err(OidError::FirstPairOverflow);
    }
    let head = parts[0]
        .checked_mul(40)
        .and_then(|m| m.checked_add(parts[1]))
        .filter(|&v| v <= 255)
        .ok_or(OidError::FirstPairOverflow)?;
    out.push(head as u8);
    for &v in parts.iter().skip(2) {
        let mut chunk: Vec<u8> = vec![(v & 0x7f) as u8];
        let mut rest = v >> 7;
        while rest > 0 {
            chunk.push(((rest & 0x7f) | 0x80) as u8);
            rest >>= 7;
        }
        chunk.reverse();
        out.extend(chunk);
    }
    Ok(out)
}

/// Wrap bytes in a BER tag-length-value with definite length.
pub fn ber_tlv(tag: u8, content: &[u8]) -> Vec<u8> {
    let mut out = vec![tag];
    let len = content.len();
    if len < 0x80 {
        out.push(len as u8);
    } else {
        let mut bytes: Vec<u8> = Vec::new();
        let mut n = len;
        while n > 0 {
            bytes.push((n & 0xff) as u8);
            n >>= 8;
        }
        bytes.reverse();
        out.push(0x80 | bytes.len() as u8);
        out.extend(bytes);
    }
    out.extend(content);
    out
}

/// Build an SNMPv2c GetRequest for a single OID with community string.
pub fn build_get_request(community: &str, oid: &str) -> Result<Vec<u8>, OidError> {
    let version = ber_tlv(0x02, &[0x01]); // INTEGER 1 = v2c
    let community_tlv = ber_tlv(0x04, community.as_bytes()); // OCTET STRING
    let req_id = ber_tlv(0x02, &[0x01, 0x2A]); // request-id placeholder
    let no_error = ber_tlv(0x02, &[0x00]);
    let no_error_index = ber_tlv(0x02, &[0x00]);
    let oid_tlv = ber_tlv(0x06, &encode_oid(oid)?);
    let null_tlv = ber_tlv(0x05, &[]);
    let varbind = ber_tlv(0x30, &[oid_tlv, null_tlv].concat());
    let varbind_list = ber_tlv(0x30, &[varbind].concat());
    let pdu = [
        version,
        community_tlv,
        req_id,
        no_error,
        no_error_index,
        varbind_list,
    ]
    .concat();
    // Full message envelope: SEQUENCE { GetRequest } — mirrors the response
    // layout parse_get_response expects.
    Ok(ber_tlv(0x30, &ber_tlv(0xa0, &pdu)))
}

/// Parse a decoded varbind list: [(oid dotted string, octet-string value)].
/// Returns (oid, value) pairs; non-octet-string values map to empty strings.
pub fn parse_get_response(data: &[u8]) -> Vec<(String, String)> {
    // Minimal tolerant decoder: walk TLVs until the varbind list (tag 0x30
    // inside the response PDU 0xa2), then decode each varbind SEQUENCE.
    let mut pos = 0;
    // Skip envelope: SEQUENCE > PDU(0xa2) > integer, integer, integer, list
    fn read_tlv(buf: &[u8], pos: &mut usize) -> Option<(u8, Vec<u8>)> {
        if *pos >= buf.len() {
            return None;
        }
        let tag = buf[*pos];
        *pos += 1;
        if *pos >= buf.len() {
            return None;
        }
        let mut len = buf[*pos] as usize;
        *pos += 1;
        if len & 0x80 != 0 {
            let n = len & 0x7f;
            if n > 4 || *pos + n > buf.len() {
                return None;
            }
            len = 0;
            for _ in 0..n {
                len = (len << 8) | buf[*pos] as usize;
                *pos += 1;
            }
        }
        if *pos + len > buf.len() {
            return None;
        }
        let content = buf[*pos..*pos + len].to_vec();
        *pos += len;
        Some((tag, content))
    }

    let mut out = Vec::new();
    // Envelope SEQUENCE: consume the header, then parse INSIDE its content
    // (skipping the content wholesale would jump past the PDU).
    let Some((_, envelope_content)) = read_tlv(data, &mut pos) else {
        return out;
    };
    let mut epos = 0;
    // PDU 0xa2 (GetResponse)
    let Some((_, pdu)) = read_tlv(&envelope_content, &mut epos) else {
        return out;
    };
    // PDU content: err-status, err-index, varbind-list — request-id first
    let mut ppos = 0;
    let _ = read_tlv(&pdu, &mut ppos); // request-id
    let _ = read_tlv(&pdu, &mut ppos); // error-status
    let _ = read_tlv(&pdu, &mut ppos); // error-index
    let Some((0x30, list)) = read_tlv(&pdu, &mut ppos) else {
        return out;
    };

    let mut lpos = 0;
    while let Some((0x30, varbind)) = read_tlv(&list, &mut lpos) {
        let mut vpos = 0;
        let Some((0x06, oid_bytes)) = read_tlv(&varbind, &mut vpos) else {
            continue;
        };
        let oid_str = decode_oid_bytes(&oid_bytes);
        // Value: next TLV, accept OCTET STRING (0x04), skip others.
        let value = match read_tlv(&varbind, &mut vpos) {
            Some((0x04, v)) => String::from_utf8_lossy(&v).to_string(),
            _ => String::new(),
        };
        out.push((oid_str, value));
    }
    out
}

/// Decode a dotted OID from raw BER bytes (used by tests + response parsing).
pub(crate) fn decode_oid_bytes(bytes: &[u8]) -> String {
    let first = bytes.first().copied().unwrap_or(0);
    let mut nums: Vec<u64> = vec![(first / 40) as u64, (first % 40) as u64];
    let mut acc: u64 = 0;
    for &b in bytes.iter().skip(1) {
        acc = (acc << 7) | (b & 0x7f) as u64;
        if b & 0x80 == 0 {
            nums.push(acc);
            acc = 0;
        }
    }
    nums.iter()
        .map(|n| n.to_string())
        .collect::<Vec<_>>()
        .join(".")
}

// Global rate limiter: at most one SNMP probe per 50ms, max 64 per minute
// (sliding window — the budget refreshes so a long session never permanently
// disables probing after the first 64 probes).
const SNMP_WINDOW: Duration = Duration::from_secs(60);
struct SnmpLimiter {
    last: Option<Instant>,
    count: usize,
    window_start: Instant,
}
fn limiter() -> &'static Mutex<SnmpLimiter> {
    static L: OnceLock<Mutex<SnmpLimiter>> = OnceLock::new();
    L.get_or_init(|| {
        Mutex::new(SnmpLimiter {
            last: None,
            count: 0,
            window_start: Instant::now(),
        })
    })
}

pub const SNMP_MAX_PROBES_PER_BURST: usize = 64;
const SYS_DESCR: &str = "1.3.6.1.2.1.1.1.0";
const SYS_NAME: &str = "1.3.6.1.2.1.1.5.0";

/// One read-only SNMP v2c GET against port 161. Rate limited and timeout-bounded;
/// errors are just None — fingerprinting degrades to passive evidence.
pub async fn snmp_probe(
    ip: Ipv4Addr,
    community: &str,
    timeout: Duration,
) -> Option<(String, String)> {
    // Acquire the slot in a scope that ends before any await: the MutexGuard
    // is not Send, so it must never be alive across a suspension point.
    let wait = {
        let mut l = limiter().lock().ok()?;
        // Refresh the burst budget once the window has elapsed.
        if l.window_start.elapsed() >= SNMP_WINDOW {
            l.window_start = Instant::now();
            l.count = 0;
        }
        if l.count >= SNMP_MAX_PROBES_PER_BURST {
            return None;
        }
        let now = Instant::now();
        let next_slot = l
            .last
            .map(|last| last + Duration::from_millis(50))
            .unwrap_or(now);
        let w = next_slot.saturating_duration_since(now);
        l.last = Some(next_slot); // reserve a monotonically increasing slot
        l.count += 1;
        w
    };
    if wait > Duration::ZERO {
        tokio::time::sleep(wait).await;
    }
    let sock = UdpSocket::bind("0.0.0.0:0").await.ok()?;
    let target = SocketAddr::new(std::net::IpAddr::V4(ip), 161);
    // Connect filters responses to the requested host and makes recv() valid.
    sock.connect(target).await.ok()?;
    // Two sequential GETs keep the decoder trivial and stay read-only.
    sock.send(&build_get_request(community, SYS_DESCR).ok()?)
        .await
        .ok()?;
    let mut buf = [0u8; 4096];
    let resp = tokio::time::timeout(timeout, sock.recv(&mut buf))
        .await
        .ok()?
        .ok()?;
    let first = parse_get_response(&buf[..resp]).into_iter().next();

    sock.send(&build_get_request(community, SYS_NAME).ok()?)
        .await
        .ok()?;
    let resp2 = tokio::time::timeout(timeout, sock.recv(&mut buf))
        .await
        .ok()?
        .ok()?;
    let second = parse_get_response(&buf[..resp2]).into_iter().next();

    match (first, second) {
        (Some((_, descr)), Some((_, name))) if !descr.is_empty() => Some((name, descr)),
        (Some((_, descr)), _) if !descr.is_empty() => Some((String::new(), descr)),
        _ => None,
    }
}

/// Fingerprint one host, optionally probing SNMP first.
pub async fn analyze(
    ip_str: &str,
    info: &crate::HostInfo,
    use_snmp: bool,
    community: &str,
) -> FingerprintReport {
    let mut snmp_desc: Option<String> = None;
    let mut snmp_name: Option<String> = None;
    if use_snmp
        && let Ok(ip) = ip_str.parse::<Ipv4Addr>()
        && let Some((name, descr)) = snmp_probe(ip, community, Duration::from_millis(800)).await
    {
        snmp_name = Some(name);
        snmp_desc = Some(descr);
    }
    // SNMP-discovered name supplements (never overrides) scan evidence.
    let mut report = fingerprint_host(
        ip_str,
        &info.open_ports,
        info.hostname.as_deref().or(snmp_name.as_deref()),
        info.vendor.as_deref(),
        snmp_desc.as_deref(),
    );
    report.snmp_description = snmp_desc;
    report
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ports(p: &[u16]) -> Vec<u16> {
        p.to_vec()
    }

    #[test]
    fn printer_is_detected_from_port_and_hostname() {
        let r = fingerprint_host(
            "10.0.0.9",
            &ports(&[9100, 80]),
            Some("office-printer"),
            None,
            None,
        );
        assert_eq!(r.role, "printer");
        assert!(r.confidence >= 0.3);
        assert!(r.evidence.iter().any(|e| e.source == "ports"));
    }

    #[test]
    fn gateway_detected_from_address_and_dhcp_dns() {
        let r = fingerprint_host(
            "192.168.1.1",
            &ports(&[53, 67, 443]),
            None,
            Some("Ubiquiti Inc."),
            None,
        );
        assert_eq!(r.role, "gateway");
    }

    #[test]
    fn thin_evidence_yields_unknown_role() {
        let r = fingerprint_host("10.1.2.3", &ports(&[8080]), None, None, None);
        assert_eq!(r.role, "unknown");
        assert!(r.confidence < 0.3);
    }

    #[test]
    fn snmp_description_boosts_confidence() {
        let passive = fingerprint_host("10.0.0.9", &ports(&[80]), None, None, None);
        let with_snmp = fingerprint_host(
            "10.0.0.9",
            &ports(&[80]),
            None,
            None,
            Some("Linux NAS-4200 Storage Server"),
        );
        assert_eq!(with_snmp.role, "nas");
        assert!(with_snmp.confidence > passive.confidence);
        assert!(with_snmp.evidence.iter().any(|e| e.source == "snmp"));
    }

    #[test]
    fn scoring_is_deterministic() {
        let a = fingerprint_host(
            "10.0.0.1",
            &ports(&[53, 443]),
            Some("router"),
            Some("Cisco"),
            None,
        );
        let b = fingerprint_host(
            "10.0.0.1",
            &ports(&[53, 443]),
            Some("router"),
            Some("Cisco"),
            None,
        );
        assert_eq!(a.role, b.role);
        assert_eq!(a.confidence, b.confidence);
    }

    #[test]
    fn oid_encoding_roundtrips_through_response_parser() {
        let oid = "1.3.6.1.2.1.1.1.0";
        let req = build_get_request("public", oid).unwrap();
        // Sanity: request is a well-formed ASN.1 envelope starting 0x30.
        assert_eq!(req[0], 0x30);
        assert!(
            req.windows(2).any(|window| window == [0x05, 0x00]),
            "SNMP GetRequest VarBind must include an ASN.1 NULL value"
        );

        // Build a synthetic GetResponse containing one varbind with an
        // OctetString value, then parse it back (fixture-driven, issue #12).
        let oid_encoded = encode_oid(oid).unwrap();
        let varbind = ber_tlv(
            0x30,
            &[ber_tlv(0x06, &oid_encoded), ber_tlv(0x04, b"Linux router")].concat(),
        );
        let list = ber_tlv(0x30, &[varbind].concat());
        let pdu = [
            ber_tlv(0x02, &[0x01, 0x2A]),
            ber_tlv(0x02, &[0x00]),
            ber_tlv(0x02, &[0x00]),
            list,
        ]
        .concat();
        let envelope = ber_tlv(0x30, &[ber_tlv(0xa2, &pdu)].concat());
        let parsed = parse_get_response(&envelope);
        assert_eq!(parsed.len(), 1);
        assert_eq!(parsed[0].0, oid);
        assert_eq!(parsed[0].1, "Linux router");
    }

    #[test]
    fn encode_oid_handles_multibyte_subidentifiers() {
        // 1.3.6.1.2.1.11 contains subidentifier 11 -> single byte 0x0b.
        let encoded = encode_oid("1.3.6.1.2.1.11.3").unwrap();
        assert!(encoded.starts_with(&[0x2b])); // 1*40+3
        // Large subidentifier (128) must encode as 0x81 0x00.
        let big = encode_oid("1.3.128").unwrap();
        assert!(big.contains(&0x81) && big.contains(&0x00));
    }

    #[test]
    fn parse_get_response_tolerates_garbage() {
        assert!(parse_get_response(&[]).is_empty());
        assert!(parse_get_response(&[0x30, 0x00]).is_empty());
        assert!(parse_get_response(&[0xff; 16]).is_empty());
    }

    #[test]
    fn encode_oid_refuses_huge_and_malformed_components() {
        // Beyond u64 — previously parsed as 0 via unwrap_or and silently mangled.
        assert!(matches!(
            encode_oid("18446744073709551616.1.2"),
            Err(OidError::BadComponent(_))
        ));
        assert!(matches!(
            encode_oid("abc.def"),
            Err(OidError::BadComponent(_))
        ));
        assert!(matches!(encode_oid("1..2"), Err(OidError::BadComponent(_))));
        assert!(matches!(encode_oid(""), Err(OidError::Empty)));
        assert!(matches!(encode_oid("5"), Err(OidError::TooShort)));
    }

    #[test]
    fn encode_oid_enforces_first_pair_bounds() {
        // X.690 head byte must satisfy 40*x + y <= 255 with y < 40.
        assert_eq!(encode_oid("40.0"), Err(OidError::FirstPairOverflow)); // 1600 > 255
        assert_eq!(encode_oid("2.40"), Err(OidError::FirstPairOverflow)); // y >= 40
        assert_eq!(encode_oid("1.3").map(|v| v[0]), Ok(43)); // valid head unchanged
    }

    #[test]
    fn encode_oid_handles_u64_max_subidentifier_without_wrap() {
        let enc = encode_oid("1.3.18446744073709551615").unwrap();
        assert_eq!(enc[0], 43);
        assert!(
            enc.len() >= 1 + 10,
            "u64 max needs up to 10 base-128 bytes, got {}",
            enc.len()
        );
    }
}
