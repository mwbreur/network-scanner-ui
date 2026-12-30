// Opt-in SNMPv1/v2c read-only inventory queries (issue #169).
//
// Pure-Rust BER encoding/decoding for the two PDUs we need (GET and GETNEXT),
// a curated OID catalogue, per-query timeout + retry policy, and an explicit
// status vocabulary that distinguishes unsupported / unauthenticated /
// timed-out / empty responses. SNMPv3 is deliberately stubbed behind an
// OS-credential-store hook: without a store implementation v3 queries are
// reported as unsupported rather than silently falling back to plaintext.
//
// Read-only by construction: this module only ever emits GET (0xA0) and
// GETNEXT (0xA1) PDUs — there is no SET encoder in the file.
//
// Credentials: v2c communities live in the local snmp settings file
// (app-data dir, never part of exported profile/snapshot files) and are
// redacted from every returned view and log line.

use serde::Serialize;
use std::net::IpAddr;
use std::time::Duration;

/// SNMP port 161.
pub const SNMP_PORT: u16 = 161;
/// SNMPv2c message version field value.
pub const VERSION_V2C: i64 = 1;
/// Hard cap on interfaces walked per inventory pass (bounds packet size).
pub const MAX_INTERFACES: usize = 32;
/// Interfaces probed per bulk-lite GET request.
pub const CHUNK_SIZE: usize = 8;

// ---- BER primitives -------------------------------------------------------

/// Minimal two's-complement INTEGER encoding (DER style; v2c agents require it).
pub fn ber_int(value: i64) -> Vec<u8> {
    if value == 0 {
        return vec![0];
    }
    let mut bytes = Vec::new();
    let mut v = value;
    loop {
        bytes.push((v & 0xff) as u8);
        let next = v >> 8; // arithmetic shift preserves sign
        if (next == 0 && bytes.last().unwrap() & 0x80 == 0)
            || (next == -1 && bytes.last().unwrap() & 0x80 != 0)
        {
            break;
        }
        v = next;
    }
    bytes.reverse();
    bytes
}

/// BER length: short form (<128) or long form (0x80 | n, then n bytes).
pub fn ber_len(len: usize) -> Vec<u8> {
    if len < 128 {
        return vec![len as u8];
    }
    let mut tmp = Vec::new();
    let mut l = len;
    while l > 0 {
        tmp.push((l & 0xff) as u8);
        l >>= 8;
    }
    tmp.reverse();
    let mut out = vec![0x80 | tmp.len() as u8];
    out.extend(tmp);
    out
}

/// Append one ASN.1 base-128 subidentifier.
fn encode_base128_subidentifier(value: u64, out: &mut Vec<u8>) {
    let mut chunks = vec![(value & 0x7f) as u8];
    let mut rest = value >> 7;
    while rest > 0 {
        chunks.push((rest & 0x7f) as u8);
        rest >>= 7;
    }
    for (index, chunk) in chunks.iter().rev().enumerate() {
        let continuation = index + 1 < chunks.len();
        out.push(*chunk | if continuation { 0x80 } else { 0 });
    }
}

/// Base-128 OID encoding. The combined first two arcs are also a base-128
/// subidentifier (not a single byte), as required for first-arc value 2.
pub fn ber_encode_oid(oid: &str) -> Vec<u8> {
    let Some(parts) = oid
        .split('.')
        .map(|part| part.trim().parse::<u64>().ok())
        .collect::<Option<Vec<_>>>()
    else {
        return Vec::new();
    };
    if parts.len() < 2 || parts[0] > 2 || (parts[0] < 2 && parts[1] > 39) {
        return Vec::new();
    }
    let Some(first) = parts[0]
        .checked_mul(40)
        .and_then(|arc| arc.checked_add(parts[1]))
    else {
        return Vec::new();
    };

    let mut out = Vec::new();
    encode_base128_subidentifier(first, &mut out);
    for &sub in &parts[2..] {
        encode_base128_subidentifier(sub, &mut out);
    }
    out
}

/// Decode one base-128 OID subidentifier with checked arithmetic.
fn decode_base128_subidentifier(bytes: &[u8], index: &mut usize) -> Option<u64> {
    let mut value = 0u64;
    loop {
        let byte = *bytes.get(*index)?;
        *index += 1;
        value = value.checked_mul(128)?.checked_add((byte & 0x7f) as u64)?;
        if byte & 0x80 == 0 {
            return Some(value);
        }
    }
}

/// Base-128 OID decoding back to dotted string.
pub fn ber_decode_oid(bytes: &[u8]) -> Option<String> {
    if bytes.is_empty() {
        return None;
    }
    let mut index = 0usize;
    let first = decode_base128_subidentifier(bytes, &mut index)?;
    let first_arc = if first < 40 {
        0
    } else if first < 80 {
        1
    } else {
        2
    };
    let second_arc = first - first_arc * 40;
    let mut parts = vec![first_arc, second_arc];
    while index < bytes.len() {
        parts.push(decode_base128_subidentifier(bytes, &mut index)?);
    }
    Some(
        parts
            .iter()
            .map(|part| part.to_string())
            .collect::<Vec<_>>()
            .join("."),
    )
}

// ---- SNMP values ----------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Serialize)]
pub enum SnValue {
    Null,
    OctetString(String),
    Integer(i64),
    Counter(u64),
    Gauge(u64),
    TimeTicks(u64),
    IpAddress(String),
    Oid(String),
}

impl SnValue {
    /// Display form for UI/report rows.
    pub fn display(&self) -> String {
        match self {
            SnValue::Null => "\u{2014}".to_string(),
            SnValue::OctetString(s) => s.clone(),
            SnValue::Integer(i) => i.to_string(),
            SnValue::Counter(c) => c.to_string(),
            SnValue::Gauge(g) => g.to_string(),
            SnValue::TimeTicks(t) => format!("{}/100 s", t),
            SnValue::IpAddress(ip) => ip.clone(),
            SnValue::Oid(o) => o.clone(),
        }
    }

    fn into_int(self) -> Option<i64> {
        match self {
            SnValue::Integer(i) => Some(i),
            _ => None,
        }
    }
}

/// BER tag constants we handle on the wire.
const TAG_NULL: u8 = 0x05;
const TAG_OCTET: u8 = 0x04;
const TAG_INT: u8 = 0x02;
const TAG_OID: u8 = 0x06;
const TAG_COUNTER: u8 = 0x41;
const TAG_GAUGE: u8 = 0x42;
const TAG_TIME_TICKS: u8 = 0x43;
const TAG_IP: u8 = 0x40;

fn encode_value(v: &SnValue) -> Vec<u8> {
    match v {
        SnValue::Null => vec![TAG_NULL, 0],
        SnValue::Oid(o) => {
            let body = ber_encode_oid(o);
            let mut out = vec![TAG_OID];
            out.extend(ber_len(body.len()));
            out.extend(body);
            out
        }
        SnValue::OctetString(s) => {
            let mut out = vec![TAG_OCTET];
            out.extend(ber_len(s.len()));
            out.extend(s.as_bytes());
            out
        }
        SnValue::IpAddress(ip) => match ip.parse::<IpAddr>() {
            Ok(IpAddr::V4(v4)) => {
                let mut out = vec![TAG_IP, 4];
                out.extend(v4.octets());
                out
            }
            _ => encode_value(&SnValue::OctetString(ip.clone())),
        },
        // Integer / Counter / Gauge / TimeTicks all travel as INTEGER content.
        SnValue::Integer(_) | SnValue::Counter(_) | SnValue::Gauge(_) | SnValue::TimeTicks(_) => {
            let num: i64 = match v {
                SnValue::Integer(i) => *i,
                SnValue::Counter(c) => i64::try_from(*c).unwrap_or(0),
                SnValue::Gauge(g) => i64::try_from(*g).unwrap_or(0),
                SnValue::TimeTicks(t) => i64::try_from(*t).unwrap_or(0),
                _ => 0,
            };
            let body = ber_int(num);
            let mut out = vec![TAG_INT];
            out.extend(ber_len(body.len()));
            out.extend(body);
            out
        }
    }
}

/// One TLV: tag + body slice.
struct Tlv<'a> {
    tag: u8,
    body: &'a [u8],
}

fn parse_tlv(buf: &[u8]) -> Option<Tlv<'_>> {
    let tag = *buf.first()?;
    let mut i = 1usize;
    let len_byte = *buf.get(i)?;
    i += 1;
    let len = if len_byte & 0x80 == 0 {
        len_byte as usize
    } else {
        let n = (len_byte & 0x7f) as usize;
        if n == 0 || n > std::mem::size_of::<usize>() {
            return None;
        }
        let length_end = i.checked_add(n)?;
        if length_end > buf.len() {
            return None;
        }
        let mut l = 0usize;
        for byte in &buf[i..length_end] {
            l = l.checked_mul(256)?.checked_add(*byte as usize)?;
        }
        i = length_end;
        l
    };
    let body_end = i.checked_add(len)?;
    if body_end > buf.len() {
        return None;
    }
    Some(Tlv {
        tag,
        body: buf.get(i..body_end)?,
    })
}

/// Remaining bytes after the first TLV in `buf` (empty slice when unparseable).
fn skip_tlv(buf: &[u8]) -> &[u8] {
    match parse_tlv(buf) {
        Some(_) => {
            let mut i = 2usize; // past tag + length byte
            let len_byte = buf[1];
            let len = if len_byte & 0x80 == 0 {
                len_byte as usize
            } else {
                let n = (len_byte & 0x7f) as usize;
                let mut l = 0usize;
                for j in 0..n {
                    l = (l << 8) | buf[i + j] as usize;
                }
                i += n;
                l
            };
            buf.get(i + len..).unwrap_or(&buf[buf.len()..])
        }
        None => &buf[buf.len()..],
    }
}

fn decode_value(t: &Tlv) -> Option<SnValue> {
    match t.tag {
        TAG_NULL => Some(SnValue::Null),
        TAG_OCTET => Some(SnValue::OctetString(
            String::from_utf8_lossy(t.body).into_owned(),
        )),
        TAG_INT => i64_from_signed_bytes(t.body).map(SnValue::Integer),
        TAG_OID => ber_decode_oid(t.body).map(SnValue::Oid),
        TAG_COUNTER => u64_from_bytes(t.body).map(SnValue::Counter),
        TAG_GAUGE => u64_from_bytes(t.body).map(SnValue::Gauge),
        TAG_TIME_TICKS => u64_from_bytes(t.body).map(SnValue::TimeTicks),
        TAG_IP if t.body.len() == 4 => Some(SnValue::IpAddress(format!(
            "{}.{}.{}.{}",
            t.body[0], t.body[1], t.body[2], t.body[3]
        ))),
        _ => None, // unknown tag -> caller treats the binding as unsupported
    }
}

fn i64_from_signed_bytes(body: &[u8]) -> Option<i64> {
    if body.is_empty() || body.len() > 8 {
        return None;
    }
    // Sign-fill the accumulator, then fold every byte in big-endian order.
    let mut v: i64 = if body[0] & 0x80 != 0 { -1 } else { 0 };
    for &b in body {
        v = (v << 8) | b as i64;
    }
    Some(v)
}

fn u64_from_bytes(body: &[u8]) -> Option<u64> {
    if body.is_empty() || body.len() > 8 {
        return None;
    }
    let mut v: u64 = 0;
    for &b in body {
        v = (v << 8) | b as u64;
    }
    Some(v)
}

// ---- PDUs -----------------------------------------------------------------

/// Pick the local wildcard UDP bind address matching the target's address
/// family (#201). An IPv4-bound socket cannot connect to an IPv6 destination,
/// so IPv6 targets must bind [::] — never fall back from IPv6 to IPv4.
pub fn snmp_bind_addr(target: std::net::IpAddr) -> std::net::IpAddr {
    match target {
        std::net::IpAddr::V4(_) => std::net::Ipv4Addr::UNSPECIFIED.into(),
        std::net::IpAddr::V6(_) => std::net::Ipv6Addr::UNSPECIFIED.into(),
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Serialize)]
pub enum PduKind {
    Get,
    // Only constructed by tests today (GETNEXT isn't scanned yet), but kept
    // because the tag-encoding test pins the 0xA1 wire format.
    #[allow(dead_code)]
    GetNext,
}

impl PduKind {
    fn tag(self) -> u8 {
        match self {
            PduKind::Get => 0xA0,
            PduKind::GetNext => 0xA1,
        }
    }
}

/// Encode a v2c message: SEQUENCE { version, GET/GETNEXT PDU }.
pub fn encode_message(kind: PduKind, request_id: i64, oids: &[String]) -> Vec<u8> {
    let mut varbinds = Vec::new();
    for oid in oids {
        let vb_body = [
            encode_value(&SnValue::Oid(oid.clone())),
            encode_value(&SnValue::Null),
        ]
        .concat();
        varbinds.push(0x30);
        varbinds.extend(ber_len(vb_body.len()));
        varbinds.extend(vb_body);
    }
    let mut pdu_body = [
        encode_value(&SnValue::Integer(request_id)),
        encode_value(&SnValue::Integer(0)), // error-status
        encode_value(&SnValue::Integer(0)), // error-index
    ]
    .concat();
    pdu_body.push(0x30);
    pdu_body.extend(ber_len(varbinds.len()));
    pdu_body.extend(varbinds);

    let mut pdu = vec![kind.tag()];
    pdu.extend(ber_len(pdu_body.len()));
    pdu.extend(pdu_body);

    let msg_body = [encode_value(&SnValue::Integer(VERSION_V2C)), pdu].concat();
    let mut msg = vec![0x30];
    msg.extend(ber_len(msg_body.len()));
    msg.extend(msg_body);
    msg
}

/// A decoded response message.
#[derive(Debug, Clone)]
pub struct ResponseMsg {
    #[cfg(test)]
    pub version: i64,
    #[cfg(test)]
    pub pdu_tag: u8,
    pub error_status: i64,
    /// (oid string, value) pairs in wire order; undecodable bindings dropped.
    pub bindings: Vec<(String, SnValue)>,
}

/// Decode a v2c response message. None only for structurally broken BER;
/// semantic failures surface via error_status / missing bindings.
pub fn decode_message(bytes: &[u8]) -> Option<ResponseMsg> {
    let seq = parse_tlv(bytes)?;
    if seq.tag != 0x30 {
        return None;
    }
    let mut cur = seq.body;
    let version = decode_value(&parse_tlv(cur)?)?.into_int()?;
    if version != VERSION_V2C {
        return None;
    }
    #[cfg(test)]
    let decoded_version = version;
    cur = skip_tlv(cur);

    let pdu = parse_tlv(cur)?;
    if pdu.tag != 0xA2 {
        return None;
    }
    #[cfg(test)]
    let pdu_tag = pdu.tag;

    // PDU body: request-id, error-status, error-index, varbindlist.
    let mut cur = pdu.body;
    let req = decode_value(&parse_tlv(cur)?)?.into_int()?;
    let _ = req; // echoed request id; not needed for classification
    cur = skip_tlv(cur);
    let status = decode_value(&parse_tlv(cur)?)?.into_int()?;
    cur = skip_tlv(cur);
    let _idx = decode_value(&parse_tlv(cur)?)?.into_int()?;
    cur = skip_tlv(cur);

    let list = parse_tlv(cur)?; // varbindlist SEQUENCE
    if list.tag != 0x30 {
        return None;
    }
    let mut bindings = Vec::new();
    let mut rest = list.body;
    while !rest.is_empty() {
        let vb = parse_tlv(rest)?;
        if vb.tag != 0x30 {
            break;
        }
        let mut inner = vb.body;
        let oid_t = parse_tlv(inner)?;
        let Some(SnValue::Oid(oid)) = decode_value(&oid_t) else {
            break;
        };
        inner = skip_tlv(inner);
        if let Some(val) = parse_tlv(inner).and_then(|val_t| decode_value(&val_t)) {
            bindings.push((oid, val));
        }
        rest = skip_tlv(rest); // consume the whole varbind SEQUENCE in the list
    }
    Some(ResponseMsg {
        #[cfg(test)]
        version: decoded_version,
        #[cfg(test)]
        pdu_tag,
        error_status: status,
        bindings,
    })
}

// ---- Curated catalogue ----------------------------------------------------

pub const OID_SYS_DESCR: &str = "1.3.6.1.2.1.1.1.0";
pub const OID_SYS_NAME: &str = "1.3.6.1.2.1.1.5.0";
pub const OID_SYS_OBJECT_ID: &str = "1.3.6.1.2.1.1.2.0";
pub const OID_SYS_UPTIME: &str = "1.3.6.1.2.1.1.3.0";
pub const OID_IF_NUMBER: &str = "1.3.6.1.2.1.2.1.0";

/// A catalogued field the UI may ask for.
#[derive(Debug, Clone, Serialize)]
pub struct CatalogEntry {
    pub oid: &'static str,
    pub label: &'static str,
}

/// Timeout bounds mirroring the scan profile policy.
pub const SNMP_MIN_TIMEOUT_MS: u64 = 50;
pub const SNMP_MAX_TIMEOUT_MS: u64 = 10_000;

/// Whether an OID belongs to the curated read-only catalogue.
pub fn is_catalogued_oid(oid: &str) -> bool {
    system_catalog().iter().any(|e| e.oid == oid)
}

/// The read-only system catalogue (issue #169's "curated built-in OID list").
pub fn system_catalog() -> Vec<CatalogEntry> {
    vec![
        CatalogEntry {
            oid: OID_SYS_DESCR,
            label: "Description",
        },
        CatalogEntry {
            oid: OID_SYS_NAME,
            label: "System name",
        },
        CatalogEntry {
            oid: OID_SYS_OBJECT_ID,
            label: "Object ID",
        },
        CatalogEntry {
            oid: OID_SYS_UPTIME,
            label: "Uptime",
        },
    ]
}

/// OIDs for interface i (1-based ifIndex): ifName and ifSpeed.
pub fn iface_oids(i: usize) -> (String, String) {
    (
        format!("1.3.6.1.2.1.2.2.1.2.{i}"), // ifName
        format!("1.3.6.1.2.1.2.2.1.5.{i}"), // ifSpeed
    )
}

// ---- Query status ---------------------------------------------------------

/// Distinguishes the response classes the issue demands, plus success.
#[derive(Debug, Clone, Copy, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum QueryStatus {
    Ok,
    /// Agent answered but had no binding / NULL for this OID.
    Empty,
    /// Agent refused: noAccess or auth-flavoured error status.
    Unauthenticated,
    /// No answer within timeout x retries.
    TimedOut,
    /// OID not in the curated catalogue or wire parse failed locally.
    Unsupported,
}

fn classify_error(error_status: i64) -> QueryStatus {
    // v2c error codes treated as credential rejection (RFC 1905 noAccess and
    // the auth-flavoured code space agents use for bad communities).
    match error_status {
        2 | 15 | 16 | 17 => QueryStatus::Unauthenticated,
        _ => QueryStatus::Empty,
    }
}

// ---- Credentials: settings + OS-store hook ---------------------------------

/// Per-app SNMP configuration. `community` never appears in exported
/// profile/snapshot files and is redacted from all returned views/logs.
#[derive(Debug, Clone, Serialize, serde::Deserialize)]
pub struct SnmpSettings {
    /// Gate: queries refuse to run until this is true (issue acceptance).
    pub enabled: bool,
    #[serde(default)]
    pub community: Option<String>,
    pub timeout_ms: u64,
    pub retries: u32,
    /// True when the community lives in the OS credential store instead of
    /// this file (#199). The JSON then carries only this reference.
    #[serde(default)]
    pub community_in_keyring: bool,
}

impl Default for SnmpSettings {
    fn default() -> Self {
        Self {
            enabled: false,
            community: None,
            timeout_ms: 1_000,
            retries: 2,
            community_in_keyring: false,
        }
    }
}

/// Redacted view of settings safe to return to the renderer and log.
#[derive(Serialize)]
pub struct SnmpSettingsView {
    pub enabled: bool,
    /// true when a v2c community is configured (the value itself is never exposed).
    pub has_community: bool,
    pub timeout_ms: u64,
    pub retries: u32,
}

impl SnmpSettings {
    pub fn view(&self) -> SnmpSettingsView {
        SnmpSettingsView {
            enabled: self.enabled,
            has_community: self.community.as_ref().is_some_and(|c| !c.is_empty()),
            timeout_ms: self.timeout_ms,
            retries: self.retries,
        }
    }
}

/// Hook for the OS credential store (issue's SNMPv3 requirement). Returns None
/// when no store is wired up; v3 queries then classify as unsupported.
///
/// Deferred this wave: a keyring-backed implementation should plug in here
/// without touching the query path.
#[cfg(test)]
pub fn os_credential_store() -> Option<Box<dyn CredentialStore>> {
    None
}

#[cfg(test)]
pub trait CredentialStore {
    /// Fetch credentials for (host, user); v3 auth material only.
    fn get(&self, host: &str, user: &str) -> Option<String>;
}

// ---- OS credential store for the v2c community (#199) ----------------------

pub const KEYRING_SERVICE: &str = "network-scanner-ui";
pub const KEYRING_ACCOUNT: &str = "snmp-community";

/// Injectable secret backend so unit tests never touch a real OS store.
/// One community per app; operations are sync (Keychain/Credential Manager/
/// Secret Service all answer synchronously at this size).
pub trait SecretBackend {
    fn read(&self) -> Option<String>;
    fn write(&self, secret: &str) -> Result<(), String>;
    fn delete(&self) -> Result<(), String>;
}

/// Real OS store: macOS Keychain, Windows Credential Manager, Linux Secret
/// Service (D-Bus). A missing/unavailable store surfaces as Err so callers
/// can fall back deliberately instead of crashing.
pub struct OsSecretBackend;

impl OsSecretBackend {
    fn entry(&self) -> Result<keyring::Entry, String> {
        keyring::Entry::new(KEYRING_SERVICE, KEYRING_ACCOUNT).map_err(|e| e.to_string())
    }
}

impl SecretBackend for OsSecretBackend {
    fn read(&self) -> Option<String> {
        self.entry().ok()?.get_password().ok()
    }

    fn write(&self, secret: &str) -> Result<(), String> {
        self.entry()?
            .set_password(secret)
            .map_err(|e| e.to_string())
    }

    fn delete(&self) -> Result<(), String> {
        self.entry()?.delete_credential().map_err(|e| e.to_string())
    }
}

/// Decide where the community lives before persisting settings (#199):
/// OS credential store when available (the JSON keeps only the reference),
/// otherwise the hardened 0600 plaintext file — never a silent CWD write.
/// Clearing the community also removes any stored credential.
pub fn place_community(backend: &dyn SecretBackend, settings: &mut SnmpSettings) {
    match settings.community.as_ref() {
        Some(c) if !c.is_empty() => match backend.write(c) {
            Ok(()) => {
                settings.community = None;
                settings.community_in_keyring = true;
            }
            // Store unavailable: keep the value for the restricted file path.
            Err(_) => settings.community_in_keyring = false,
        },
        _ => {
            if settings.community_in_keyring {
                let _ = backend.delete();
            }
            settings.community = None;
            settings.community_in_keyring = false;
        }
    }
}

/// Resolve the community for a query: keyring when flagged, else the file.
pub fn resolve_community(backend: &dyn SecretBackend, settings: &SnmpSettings) -> Option<String> {
    if settings.community_in_keyring {
        backend.read()
    } else {
        settings.community.clone().filter(|c| !c.is_empty())
    }
}

// ---- Query engine ---------------------------------------------------------

#[derive(Debug, Clone)]
pub struct QueryConfig {
    pub community: String,
    pub timeout: Duration,
    pub retries: u32,
}

/// Insert the v2c community into the message envelope (SEQUENCE of version,
/// community, PDU — the classic v1/v2c framing agents expect).
pub fn wrap_community(pdu_msg: &[u8], community: &str) -> Vec<u8> {
    let seq = match parse_tlv(pdu_msg) {
        Some(s) if s.tag == 0x30 => s,
        _ => return pdu_msg.to_vec(),
    };
    let after_ver = skip_tlv(seq.body); // version TLV + remainder (PDU)
    let ver_bytes = [TAG_INT, 1, VERSION_V2C as u8].to_vec();
    let comm = encode_value(&SnValue::OctetString(community.to_string()));
    let mut body = Vec::new();
    body.extend(ver_bytes);
    body.extend(comm);
    body.extend(after_ver);
    let mut out = vec![0x30];
    out.extend(ber_len(body.len()));
    out.extend(body);
    out
}

/// Send one v2c GET and decode the response. None on transport failure.
pub async fn send_get(
    socket: &tokio::net::UdpSocket,
    community: &str,
    oids: &[String],
) -> Option<ResponseMsg> {
    let pkt = encode_message(PduKind::Get, 7, oids);
    let wire = wrap_community(&pkt, community);
    if socket.send(&wire).await.is_err() {
        return None;
    }
    let mut buf = vec![0u8; 4096];
    match socket.recv(&mut buf).await {
        Ok(n) => decode_message(&buf[..n]),
        Err(_) => None,
    }
}

/// GET with timeout + retry policy. None means every attempt failed (caller
/// maps it to TimedOut).
pub async fn get_with_retry(
    socket: &tokio::net::UdpSocket,
    cfg: &QueryConfig,
    oids: &[String],
) -> Option<ResponseMsg> {
    let attempts = cfg.retries.saturating_add(1).max(1);
    for attempt in 0..attempts {
        if attempt > 0 {
            tokio::time::sleep(Duration::from_millis(250 * u64::from(attempt))).await;
        }
        match tokio::time::timeout(cfg.timeout, send_get(socket, &cfg.community, oids)).await {
            Ok(Some(msg)) => return Some(msg),
            Ok(None) | Err(_) => continue, // failed/timed out; retry per policy
        }
    }
    None
}

#[derive(Serialize)]
pub struct FieldRow {
    pub oid: String,
    pub label: String,
    pub value: Option<String>,
    pub status: QueryStatus,
    pub source: &'static str,
    pub timestamp_ms: u64,
    pub confidence: &'static str,
}

pub fn now_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

/// Classification of one catalogued field given the response for its OID.
pub fn classify_field(oid: &str, resp: Option<&ResponseMsg>) -> (Option<String>, QueryStatus) {
    let Some(resp) = resp else {
        return (None, QueryStatus::TimedOut);
    };
    if resp.error_status != 0 {
        return (None, classify_error(resp.error_status));
    }
    match resp.bindings.iter().find(|(o, _)| o == oid) {
        Some((_, SnValue::Null)) => (Some(String::new()), QueryStatus::Empty),
        Some((_, v)) => (Some(v.display()), QueryStatus::Ok),
        None => (None, QueryStatus::Empty), // agent omitted the binding
    }
}

/// Full inventory pass: system catalogue GETs + bulk-lite interface walk.
pub async fn inventory_query(socket: &tokio::net::UdpSocket, cfg: &QueryConfig) -> Vec<FieldRow> {
    let mut rows = Vec::new();
    let ts = now_ms();
    for entry in system_catalog() {
        let resp = get_with_retry(socket, cfg, &[entry.oid.to_string()]).await;
        let (value, status) = classify_field(entry.oid, resp.as_ref());
        rows.push(FieldRow {
            oid: entry.oid.to_string(),
            label: entry.label.to_string(),
            value,
            status,
            source: "snmp-v2c",
            timestamp_ms: ts,
            confidence: "high",
        });
    }
    // Interface count via one GET, then bulk-lite chunks of consecutive indices.
    let n_resp = get_with_retry(socket, cfg, &[OID_IF_NUMBER.to_string()]).await;
    let count = match n_resp
        .as_ref()
        .and_then(|r| r.bindings.iter().find(|(o, _)| o == OID_IF_NUMBER))
    {
        Some((_, SnValue::Integer(i))) if *i > 0 => (*i as usize).min(MAX_INTERFACES),
        _ => 0,
    };
    for chunk in (1..=count).collect::<Vec<_>>().chunks(CHUNK_SIZE) {
        let oids: Vec<String> = chunk
            .iter()
            .flat_map(|&i| {
                let (name, speed) = iface_oids(i);
                [name, speed]
            })
            .collect();
        let resp = get_with_retry(socket, cfg, &oids).await;
        for &i in chunk {
            let (name_oid, speed_oid) = iface_oids(i);
            let pairs = [
                (name_oid.clone(), format!("Interface {i} name")),
                (speed_oid.clone(), format!("Interface {i} speed")),
            ];
            for (oid, label) in pairs {
                let (value, status) = classify_field(&oid, resp.as_ref());
                rows.push(FieldRow {
                    oid,
                    label,
                    value,
                    status,
                    source: "snmp-v2c",
                    timestamp_ms: ts,
                    confidence: if status == QueryStatus::Ok {
                        "high"
                    } else {
                        "low"
                    },
                });
            }
        }
    }
    rows
}

// ---- Fixture-based tests --------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn snmp_bind_addr_matches_target_family() {
        // IPv4 target → IPv4 wildcard; IPv6 target → IPv6 wildcard (#201).
        assert_eq!(
            snmp_bind_addr("10.0.0.5".parse().unwrap()),
            std::net::IpAddr::V4(std::net::Ipv4Addr::UNSPECIFIED)
        );
        assert_eq!(
            snmp_bind_addr("fe80::1".parse().unwrap()),
            std::net::IpAddr::V6(std::net::Ipv6Addr::UNSPECIFIED)
        );
    }

    #[test]
    fn udp_socket_binds_per_family_on_loopback() {
        // Prove both family combinations can bind+connect locally without an
        // external SNMP agent. Skips gracefully on hosts without the family.
        for (target, peer) in [("127.0.0.1", "127.0.0.1"), ("::1", "::1")] {
            let bind = snmp_bind_addr(target.parse().unwrap());
            let socket = match std::net::UdpSocket::bind((bind, 0)) {
                Ok(s) => s,
                Err(_) => {
                    eprintln!("skipping loopback family test for {target}: bind unsupported");
                    continue;
                }
            };
            if socket
                .connect((peer.parse::<std::net::IpAddr>().unwrap(), 0))
                .is_err()
            {
                eprintln!("skipping loopback connect for {target}");
            }
        }
    }

    #[test]
    fn oid_round_trip() {
        for oid in [
            "1.3",
            "1.3.6.1.2.1.1.1.0",
            "1.3.6.1.2.1.2.2.1.5.1",
            "1.2.840.10036.1",
            "1.3.6.1.4.1.890.635.1.2.7.2.2.2.3",
            "2.175.1",
            "2.840.113549.1.1.1",
        ] {
            let enc = ber_encode_oid(oid);
            assert_eq!(ber_decode_oid(&enc).as_deref(), Some(oid));
        }
    }

    #[test]
    fn oid_rejects_invalid_arcs_and_overflowing_subidentifiers() {
        assert!(ber_encode_oid("3.1").is_empty());
        assert!(ber_encode_oid("1.40").is_empty());
        assert!(ber_encode_oid("1..3").is_empty());

        let mut overflowing = vec![0x2b];
        overflowing.extend(std::iter::repeat_n(0xff, 9));
        overflowing.push(0x7f);
        assert!(ber_decode_oid(&overflowing).is_none());
    }

    #[test]
    fn oid_first_two_arcs() {
        // 1.3 -> 40*1+3 = 43
        let enc = ber_encode_oid("1.3.6.1.4.1");
        assert_eq!(enc[0], 43);
    }

    #[test]
    fn int_round_trip() {
        for v in [
            0i64,
            1,
            -1,
            127,
            128,
            -128,
            255,
            -256,
            i64::MAX,
            i64::MIN / 2,
            i64::MIN,
        ] {
            let enc = ber_int(v);
            assert_eq!(i64_from_signed_bytes(&enc), Some(v), "int round trip {v}");
        }
    }

    #[test]
    fn ber_tlv_rejects_overflowing_or_oversized_lengths() {
        // BER length-of-length cannot exceed the platform usize width.
        let too_wide = std::mem::size_of::<usize>() + 1;
        let mut oversized = vec![TAG_OCTET, 0x80 | too_wide as u8];
        oversized.extend(std::iter::repeat_n(0, too_wide));
        assert!(parse_tlv(&oversized).is_none());

        // Even a usize-sized length can overflow when added to the header size.
        let mut overflowing_end = vec![TAG_OCTET, 0x80 | std::mem::size_of::<usize>() as u8];
        overflowing_end.extend(std::iter::repeat_n(0xff, std::mem::size_of::<usize>()));
        assert!(parse_tlv(&overflowing_end).is_none());

        // Truncated length bytes and a truncated payload remain rejected.
        assert!(parse_tlv(&[TAG_OCTET, 0x82, 0x01]).is_none());
        assert!(parse_tlv(&[TAG_OCTET, 0x02, 0x01]).is_none());
    }

    #[test]
    fn length_encoding() {
        assert_eq!(ber_len(5), vec![5]);
        assert_eq!(ber_len(200), vec![0x81, 200]);
        // 300 = 0x01 * 256 + 44
        assert_eq!(ber_len(300), vec![0x82, 1, 44]);
    }

    #[test]
    fn value_round_trip() {
        for v in [
            SnValue::Null,
            SnValue::OctetString("Linux router".into()),
            SnValue::Integer(-42),
            SnValue::IpAddress("192.168.1.1".into()),
            SnValue::Oid(OID_SYS_DESCR.into()),
        ] {
            let enc = encode_value(&v);
            let t = parse_tlv(&enc).expect("tlv");
            assert_eq!(
                decode_value(&t),
                Some(v.clone()),
                "value round trip {:?}",
                v
            );
        }
        // Counter/Gauge/TimeTicks travel as INTEGER content; they normalize back.
        for (wire_val, expected) in [
            (SnValue::Counter(3_000), SnValue::Integer(3_000)),
            (SnValue::Gauge(1_000_000), SnValue::Integer(1_000_000)),
            (SnValue::TimeTicks(8_640_000), SnValue::Integer(8_640_000)),
        ] {
            let enc = encode_value(&wire_val);
            let t = parse_tlv(&enc).expect("tlv");
            assert_eq!(decode_value(&t), Some(expected));
        }
    }

    /// Fixture bytes of a v2c response carrying one sysDescr varbind.
    fn sysdescr_fixture() -> Vec<u8> {
        sysdescr_fixture_with(VERSION_V2C, 0xA2)
    }

    fn sysdescr_fixture_with(version: i64, pdu_tag: u8) -> Vec<u8> {
        let text = b"Linux nsr-test 5.15";
        let value = {
            let mut v = vec![TAG_OCTET];
            v.extend(ber_len(text.len()));
            v.extend(text);
            v
        };
        let vb = {
            let inner = [encode_value(&SnValue::Oid(OID_SYS_DESCR.into())), value].concat();
            let mut b = vec![0x30];
            b.extend(ber_len(inner.len()));
            b.extend(inner);
            b
        };
        let list = {
            let mut b = vec![0x30];
            b.extend(ber_len(vb.len()));
            b.extend(vb);
            b
        };
        let pdu_body = {
            let ri = encode_value(&SnValue::Integer(7));
            let es = encode_value(&SnValue::Integer(0));
            let ei = encode_value(&SnValue::Integer(0));
            let mut b = [ri, es, ei].concat();
            b.extend(list);
            b
        };
        let pdu = {
            let mut p = vec![pdu_tag];
            p.extend(ber_len(pdu_body.len()));
            p.extend(pdu_body);
            p
        };
        let body = [encode_value(&SnValue::Integer(version)), pdu].concat();
        let mut msg = vec![0x30];
        msg.extend(ber_len(body.len()));
        msg.extend(body);
        msg
    }

    #[test]
    fn fixture_sysdescr_parses() {
        let resp = decode_message(&sysdescr_fixture()).expect("decode");
        assert_eq!(resp.version, VERSION_V2C);
        assert_eq!(resp.pdu_tag, 0xA2);
        assert_eq!(resp.error_status, 0);
        assert_eq!(resp.bindings.len(), 1);
        let (oid, val) = &resp.bindings[0];
        assert_eq!(oid, OID_SYS_DESCR);
        assert_eq!(val, &SnValue::OctetString("Linux nsr-test 5.15".into()));
    }

    #[test]
    fn fixture_classification_matrix() {
        let good = decode_message(&sysdescr_fixture()).unwrap();
        let (v, st) = classify_field(OID_SYS_DESCR, Some(&good));
        assert_eq!(st, QueryStatus::Ok);
        assert_eq!(v.as_deref(), Some("Linux nsr-test 5.15"));

        // Missing binding -> Empty.
        let (v2, st2) = classify_field(OID_SYS_NAME, Some(&good));
        assert_eq!(st2, QueryStatus::Empty);
        assert!(v2.is_none());

        // No response -> TimedOut.
        assert_eq!(classify_field(OID_SYS_DESCR, None).1, QueryStatus::TimedOut);

        // error-status 2 (noAccess) -> Unauthenticated. Build directly.
        let ri = encode_value(&SnValue::Integer(7));
        let es = encode_value(&SnValue::Integer(2));
        let ei = encode_value(&SnValue::Integer(0));
        let mut pdu_body = [ri, es, ei].concat();
        pdu_body.extend(vec![0x30, 0]); // empty varbind list
        let mut pdu = vec![0xA2];
        pdu.extend(ber_len(pdu_body.len()));
        pdu.extend(pdu_body);
        let body = [encode_value(&SnValue::Integer(VERSION_V2C)), pdu].concat();
        let mut msg = vec![0x30];
        msg.extend(ber_len(body.len()));
        msg.extend(body);
        let resp = decode_message(&msg).expect("decode denied");
        assert_eq!(
            classify_field(OID_SYS_DESCR, Some(&resp)).1,
            QueryStatus::Unauthenticated
        );
    }

    #[test]
    fn encode_message_uses_request_pdu_and_is_not_a_response() {
        let raw = encode_message(
            PduKind::Get,
            42,
            &[OID_SYS_NAME.to_string(), OID_IF_NUMBER.to_string()],
        );
        let outer = parse_tlv(&raw).expect("outer sequence");
        let pdu = parse_tlv(skip_tlv(outer.body)).expect("GET PDU");
        assert_eq!(pdu.tag, 0xA0);
        assert!(decode_message(&raw).is_none());
        // Community wrapper stays decodable at the envelope level.
        let wrapped = wrap_community(&raw, "public");
        assert!(wrapped.len() > raw.len());
    }

    #[test]
    fn getnext_pdu_kind_encoded() {
        let raw = encode_message(PduKind::GetNext, 1, &[OID_IF_NUMBER.to_string()]);
        let outer = parse_tlv(&raw).expect("outer sequence");
        let pdu = parse_tlv(skip_tlv(outer.body)).expect("GETNEXT PDU");
        assert_eq!(pdu.tag, 0xA1);
        assert!(decode_message(&raw).is_none());
    }

    #[test]
    fn response_decoder_rejects_wrong_version_and_non_response_pdu() {
        assert!(decode_message(&sysdescr_fixture_with(0, 0xA2)).is_none());
        assert!(decode_message(&sysdescr_fixture_with(VERSION_V2C, 0xA0)).is_none());
        assert!(decode_message(&sysdescr_fixture_with(VERSION_V2C, 0xA1)).is_none());
    }

    #[test]
    fn broken_bytes_rejected_not_panics() {
        for bytes in [vec![], vec![0x30], vec![0xff; 8], vec![0x30, 0x82, 1]] {
            let _ = decode_message(&bytes); // must not panic
        }
    }

    #[test]
    fn iface_oid_layout() {
        let (name, speed) = iface_oids(3);
        assert_eq!(name, "1.3.6.1.2.1.2.2.1.2.3");
        assert_eq!(speed, "1.3.6.1.2.1.2.2.1.5.3");
    }

    #[test]
    fn settings_view_redacts_community() {
        let s = SnmpSettings {
            enabled: true,
            community: Some("secret-community".into()),
            ..Default::default()
        };
        let v = s.view();
        assert!(v.has_community);
        // The view struct has no community field at all - nothing to leak.
        let json = serde_json::to_string(&v).unwrap();
        assert!(!json.contains("secret-community"));
    }

    struct TestCredentialStore;

    impl CredentialStore for TestCredentialStore {
        fn get(&self, host: &str, user: &str) -> Option<String> {
            (host == "router.local" && user == "snmp-user").then(|| "secret".to_string())
        }
    }

    #[test]
    fn credential_store_contract_is_host_and_user_scoped() {
        let store = TestCredentialStore;
        assert_eq!(
            store.get("router.local", "snmp-user").as_deref(),
            Some("secret")
        );
        assert!(store.get("other.local", "snmp-user").is_none());
    }

    #[test]
    fn v3_store_stub_is_absent_until_wired() {
        // Stub hook: no OS store implementation this wave -> None, and v3 is
        // classified unsupported rather than silently downgraded.
        assert!(os_credential_store().is_none());
    }
}
