//! Minimal DNS client for reverse (PTR) lookups.
//!
//! The project avoids heavy dependency trees, so instead of pulling in a full
//! resolver we speak just enough of RFC 1035 to ask a nameserver for the PTR
//! records of an `ip6.arpa` (or `in-addr.arpa`) name. Queries are sent over
//! UDP with a short timeout; responses are parsed with standard label
//! compression support.

use std::time::Duration;

/// DNS query type codes we care about.
const QTYPE_PTR: u16 = 12;

/// Local stub resolver (systemd-resolved) used only when `/etc/resolv.conf`
/// yields nothing on Linux. Public resolvers are deliberately NOT used:
/// PTR lookups of private reverse zones must not be disclosed to public DNS
/// (#41). There is no public fallback anywhere in this module.
const LOCAL_STUB_RESOLVER: &str = "127.0.0.53:53";

/// Read up to two nameserver addresses from `/etc/resolv.conf`.
fn resolver_endpoint(ip: &str) -> Option<String> {
    match ip.parse::<std::net::IpAddr>().ok()? {
        std::net::IpAddr::V4(addr) => Some(format!("{addr}:53")),
        std::net::IpAddr::V6(addr) => Some(format!("[{addr}]:53")),
    }
}

/// Read up to two nameserver addresses from /etc/resolv.conf.
// Called only from the Linux platform_resolvers(); unreferenced elsewhere.
#[allow(dead_code)]
pub fn resolvconf_servers() -> Vec<String> {
    let Ok(text) = std::fs::read_to_string("/etc/resolv.conf") else {
        return Vec::new();
    };
    let mut servers = Vec::new();
    for line in text.lines() {
        if let Some(rest) = line.strip_prefix("nameserver")
            && let Some(endpoint) = resolver_endpoint(rest.trim())
        {
            servers.push(endpoint);
            if servers.len() == 2 {
                break;
            }
        }
    }
    servers
}

/// Nameservers of the operating system's active resolver configuration, in
/// order. Linux: `/etc/resolv.conf` (plus the local systemd-resolved stub
/// when that file yields nothing). macOS: `scutil --dns`. Windows: a real
/// `ipconfig /all` run. This preserves VPN/split-DNS routing and never
/// substitutes a public resolver (#41).
/// Cached process-wide: enrichment runs one lookup per scanned host, and
/// re-running `ipconfig /all` / `scutil --dns` per host flashed hundreds of
/// console windows on Windows (field report). Resolvers do not change
/// meaningfully within a session; a restart picks up network changes.
static SYSTEM_RESOLVERS: std::sync::OnceLock<Vec<String>> = std::sync::OnceLock::new();
pub fn system_resolvers() -> Vec<String> {
    SYSTEM_RESOLVERS
        .get_or_init(|| dedupe_resolvers(platform_resolvers()))
        .clone()
}

fn dedupe_resolvers(servers: Vec<String>) -> Vec<String> {
    let mut servers = servers;
    if servers.is_empty() && cfg!(target_os = "linux") {
        servers.push(LOCAL_STUB_RESOLVER.to_string());
    }
    // De-duplicate while preserving resolver order.
    let mut unique: Vec<String> = Vec::new();
    for s in servers {
        if !unique.iter().any(|x| x == &s) {
            unique.push(s);
        }
    }
    unique
}

#[cfg(target_os = "linux")]
fn platform_resolvers() -> Vec<String> {
    resolvconf_servers()
}

#[cfg(target_os = "macos")]
fn platform_resolvers() -> Vec<String> {
    let mut command = crate::discovery::hide_console(std::process::Command::new("scutil"));
    command.arg("--dns");
    let output = command
        .output()
        .map(|o| String::from_utf8_lossy(&o.stdout).into_owned())
        .unwrap_or_default();
    resolvers_from_scutil(&output)
}

#[cfg(target_os = "windows")]
fn platform_resolvers() -> Vec<String> {
    let mut command = crate::discovery::hide_console(std::process::Command::new("ipconfig"));
    command.arg("/all");
    let output = command
        .output()
        .map(|o| String::from_utf8_lossy(&o.stdout).into_owned())
        .unwrap_or_default();
    crate::discovery::resolvers_from_ipconfig(&output)
        .into_iter()
        .filter_map(|ip| resolver_endpoint(&ip))
        .collect()
}

#[cfg(not(any(target_os = "linux", target_os = "macos", target_os = "windows")))]
fn platform_resolvers() -> Vec<String> {
    Vec::new()
}

/// Parse `scutil --dns` output (macOS): every "nameserver[N] : address"
/// line, in resolver order, as "address:53". IPv4 and IPv6 both accepted;
/// duplicates dropped. Pure function, unit-tested on every platform.
#[allow(dead_code)] // used on macOS builds; unit-tested everywhere
pub(crate) fn resolvers_from_scutil(output: &str) -> Vec<String> {
    let mut servers: Vec<String> = Vec::new();
    for line in output.lines() {
        let trimmed = line.trim();
        if !trimmed.starts_with("nameserver[") {
            continue;
        }
        // Split at the FIRST colon: the separator precedes any IPv6 address.
        if let Some((_, after)) = trimmed.split_once(':') {
            let value = after.trim();
            if let Some(entry) = resolver_endpoint(value)
                && !servers.contains(&entry)
            {
                servers.push(entry);
            }
        }
    }
    servers
}

/// Encode a DNS query for `name` with QTYPE=PTR into wire format (RFC 1035 §4).
pub fn build_ptr_query(id: u16, name: &str) -> Vec<u8> {
    let mut out = Vec::with_capacity(64);
    out.extend_from_slice(&id.to_be_bytes());
    // flags: standard query, recursion desired
    out.extend_from_slice(&0x0100u16.to_be_bytes());
    // qdcount=1, ancount=nscount=arcount=0 (four 16-bit counts = 8 bytes)
    out.extend_from_slice(&[0, 1, 0, 0, 0, 0, 0, 0]);
    for label in name.trim_matches('.').split('.') {
        out.push(label.len() as u8);
        out.extend_from_slice(label.as_bytes());
    }
    out.push(0); // root label
    out.extend_from_slice(&QTYPE_PTR.to_be_bytes());
    out.extend_from_slice(&1u16.to_be_bytes()); // QCLASS=IN
    out
}

/// Parse a DNS response and return the first PTR answer name, if any.
///
/// The packet must be a response to *our* query (#45): matching transaction
/// ID, QR=1, QUERY opcode, NOERROR rcode, and an echoed question section
/// with the same name/type/class we asked for. Resource-record boundaries
/// are validated with checked arithmetic and the decoded PTR name may not
/// consume more than its declared RDLENGTH. Truncated, mismatched,
/// compressed-loop and malformed records are ignored. Handles label
/// compression as required by RFC 1035 §4.1.4.
pub fn parse_ptr_response(bytes: &[u8], expected_id: u16, query_name: &str) -> Option<String> {
    if bytes.len() < 12 {
        return None;
    }
    let id = u16::from_be_bytes([bytes[0], bytes[1]]);
    if id != expected_id {
        return None; // transaction ID mismatch: not our response
    }
    let flags = u16::from_be_bytes([bytes[2], bytes[3]]);
    if flags & 0x8000 == 0 {
        return None; // QR must be set: this has to be a response
    }
    if flags & 0x7800 != 0 {
        return None; // opcode must be QUERY (0)
    }
    if flags & 0x000F != 0 {
        return None; // rcode must be NOERROR
    }
    let qdcount = u16::from_be_bytes([bytes[4], bytes[5]]) as usize;
    let ancount = u16::from_be_bytes([bytes[6], bytes[7]]) as usize;
    if qdcount != 1 || ancount == 0 {
        return None;
    }

    // The echoed question section must match the query we sent.
    let (qname, mut pos) = read_name(bytes, 12, None)?;
    if !qname.eq_ignore_ascii_case(query_name.trim_matches('.')) {
        return None;
    }
    let after_question = pos.checked_add(4)?; // QTYPE + QCLASS must fit
    if after_question > bytes.len() {
        return None;
    }
    let qtype = u16::from_be_bytes([bytes[pos], bytes[pos + 1]]);
    let qclass = u16::from_be_bytes([bytes[pos + 2], bytes[pos + 3]]);
    if qtype != QTYPE_PTR || qclass != 1 {
        return None; // must echo the PTR/IN question
    }
    pos = after_question;

    for _ in 0..ancount.min(8) {
        let (name, after_name) = read_name(bytes, pos, None)?;
        pos = after_name;
        // TYPE(2) + CLASS(2) + TTL(4) + RDLENGTH(2), checked arithmetic.
        let rdata = pos.checked_add(10)?;
        if rdata > bytes.len() {
            return None; // truncated RR header
        }
        let rtype = u16::from_be_bytes([bytes[pos], bytes[pos + 1]]);
        let rdlength = u16::from_be_bytes([bytes[pos + 8], bytes[pos + 9]]) as usize;
        let rdata_end = rdata.checked_add(rdlength)?;
        if rdata_end > bytes.len() {
            return None; // RDLENGTH runs past the packet
        }
        if rtype == QTYPE_PTR {
            // PTR rdata is itself a domain name; its inline labels may not
            // exceed the declared RDLENGTH.
            let (ptr_name, _) = read_name(bytes, rdata, Some(rdata_end))?;
            let trimmed = ptr_name.trim_end_matches('.');
            if !trimmed.is_empty() && !name.is_empty() {
                return Some(trimmed.to_string());
            }
        }
        pos = rdata_end;
    }
    None
}

/// Decode a DNS name at `pos`, following compression pointers.
/// Decode a DNS name at `pos`, following compression pointers. Returns the
/// name and the position just past the *original* occurrence. When `limit`
/// is Some, inline (non-pointer) label bytes must end at or before `limit`:
/// keeps PTR rdata decoding inside its declared RDLENGTH. Compression
/// pointers may still target anywhere inside the packet (that is how answer
/// names reference the question section); loops are rejected by the guard.
fn read_name(bytes: &[u8], start: usize, limit: Option<usize>) -> Option<(String, usize)> {
    let mut pos = start;
    let mut labels: Vec<String> = Vec::new();
    let mut jumps = 0usize;
    let mut end_pos = start;
    let mut jumped = false;
    loop {
        if pos >= bytes.len() {
            return None;
        }
        let len = bytes[pos] as usize;
        if len == 0 {
            if !jumped {
                end_pos = pos + 1;
            }
            break;
        }
        if len & 0xC0 == 0xC0 {
            let after = pos.checked_add(2)?;
            if after > bytes.len() || (!jumped && limit.is_some_and(|bound| after > bound)) {
                return None;
            }
            // RFC 1035 §4.1.4: a compression pointer occupies exactly two
            // bytes — the length byte's top two bits (0xC0) plus ONE offset
            // byte. Offset = ((len & 0x3F) << 8) | bytes[pos + 1].
            let offset = ((len & 0x3F) << 8) | bytes[pos + 1] as usize;
            // The two pointer bytes are consumed by THIS name even when we
            // must report consumption past the pointer, not back at start.
            // The first pointer terminates the encoded name at the original
            // occurrence, regardless of whether inline labels preceded it.
            // Later pointer hops must not change the caller's packet position.
            if !jumped {
                end_pos = after;
            }
            jumps += 1;
            if jumps > 32 {
                return None; // malformed pointer loop guard
            }
            pos = offset;
            jumped = true;
            continue;
        }
        let end = pos.checked_add(1 + len)?;
        let bound = if jumped {
            bytes.len()
        } else {
            limit.unwrap_or(bytes.len())
        };
        if end > bound {
            return None;
        }
        labels.push(String::from_utf8_lossy(&bytes[pos + 1..end]).into_owned());
        pos = end;
    }
    if labels.is_empty() {
        return None;
    }
    Some((labels.join("."), end_pos))
}

/// Look up the PTR record for `name` via UDP DNS against the operating
/// system's resolvers, in order; returns the first valid answer or None.
/// No public resolver is ever used as a fallback (#41).
pub async fn ptr_lookup(name: &str, timeout: Duration) -> Option<String> {
    let servers = system_resolvers();
    if servers.is_empty() {
        return None; // no OS resolver configured: give up rather than leak
    }
    let id = rand_id();
    let query = build_ptr_query(id, name);
    for server in servers {
        let Ok(server_addr) = server.parse::<std::net::SocketAddr>() else {
            continue;
        };
        // A UDP socket must use the same address family as its resolver.
        let bind_addr = if server_addr.is_ipv4() {
            "0.0.0.0:0"
        } else {
            "[::]:0"
        };
        let socket = match tokio::net::UdpSocket::bind(bind_addr).await {
            Ok(s) => s,
            Err(_) => continue,
        };
        if socket.connect(server_addr).await.is_err() {
            continue;
        }
        if socket.send(&query).await.is_err() {
            continue;
        }
        let mut buf = [0u8; 2048];
        let received = tokio::time::timeout(timeout, socket.recv(&mut buf)).await;
        if let Ok(Ok(n)) = received
            && let Some(host) = parse_ptr_response(&buf[..n], id, name)
        {
            return Some(host);
        }
    }
    None
}

/// Cheap pseudo-random query ID (no rand crate dependency).
fn rand_id() -> u16 {
    use std::time::{SystemTime, UNIX_EPOCH};
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos() as u64)
        .unwrap_or(0);
    // Mix bits so consecutive queries do not share low-order patterns.
    ((nanos >> 16) ^ (nanos.wrapping_mul(0x9E37_79B9_7F4A_7C15) >> 32)) as u16
}

#[cfg(test)]
mod tests {
    use super::*;

    fn question_and_answer(name: &str, ptr: &str) -> Vec<u8> {
        // Build: header + question + answer with compressed name pointer.
        let mut out = build_ptr_query(0x1234, name);
        out[2] |= 0x80; // QR: this is a response, not a query
        // patch ancount to 1
        out[6] = 0;
        out[7] = 1;
        // answer: pointer to the question name (offset 12 — where its first
        // label begins), type PTR, class IN, TTL 300, rdlength, rdata.
        out.extend_from_slice(&[0xC0, 0x0C]);
        out.extend_from_slice(&QTYPE_PTR.to_be_bytes());
        out.extend_from_slice(&1u16.to_be_bytes());
        out.extend_from_slice(&300u32.to_be_bytes());
        let labels: Vec<&str> = ptr.split('.').collect();
        let mut rdata = Vec::new();
        for label in labels {
            rdata.push(label.len() as u8);
            rdata.extend_from_slice(label.as_bytes());
        }
        rdata.push(0);
        out.extend_from_slice(&(rdata.len() as u16).to_be_bytes());
        out.extend_from_slice(&rdata);
        out
    }

    #[test]
    fn builds_rfc1035_ptr_query() {
        let q = build_ptr_query(0xABCD, "1.0.0.127.ip6.arpa");
        assert_eq!(&q[0..2], &[0xAB, 0xCD]); // id
        assert_eq!(&q[2..4], &[0x01, 0x00]); // RD flag set, standard query
        assert_eq!(&q[4..6], &[0, 1]); // one question
        assert_eq!(&q[6..12], &[0, 0, 0, 0, 0, 0]); // an/ns/ar counts all zero
        // first label: "1" — the question section starts right after the 12-byte header
        assert_eq!(q[12], 1);
        assert_eq!(&q[13..14], b"1");
        // qtype PTR + qclass IN are the last four bytes
        assert_eq!(&q[q.len() - 4..], &[0x00, 0x0C, 0x00, 0x01]);
    }

    /// Wire length of a DNS-encoded name: per-label length prefix + root.
    fn encoded_name_len(name: &str) -> usize {
        name.split('.').map(|l| 1 + l.len()).sum::<usize>() + 1
    }

    #[test]
    fn parses_compressed_ptr_answer() {
        let resp = question_and_answer("a.b.ip6.arpa", "router.lan");
        assert_eq!(
            parse_ptr_response(&resp, 0x1234, "a.b.ip6.arpa").as_deref(),
            Some("router.lan")
        );
    }

    #[test]
    fn rejects_wrong_transaction_id() {
        let resp = question_and_answer("a.b.ip6.arpa", "router.lan");
        assert!(parse_ptr_response(&resp, 0x9999, "a.b.ip6.arpa").is_none());
    }

    #[test]
    fn rejects_non_response_and_error_rcodes() {
        let resp = question_and_answer("a.b.ip6.arpa", "router.lan");
        let mut query_like = resp.clone();
        query_like[2] &= !0x80; // QR cleared: query, not response
        assert!(parse_ptr_response(&query_like, 0x1234, "a.b.ip6.arpa").is_none());
        let mut nx = resp.clone();
        nx[3] = 0x83; // RCODE NXDOMAIN
        assert!(parse_ptr_response(&nx, 0x1234, "a.b.ip6.arpa").is_none());
        let mut sf = resp.clone();
        sf[3] = 0x82; // RCODE SERVFAIL
        assert!(parse_ptr_response(&sf, 0x1234, "a.b.ip6.arpa").is_none());
    }

    #[test]
    fn rejects_mismatched_question() {
        let resp = question_and_answer("a.b.ip6.arpa", "router.lan");
        assert!(parse_ptr_response(&resp, 0x1234, "c.d.ip6.arpa").is_none());
        // Echoed question with the wrong QTYPE is rejected too.
        let mut bad = resp.clone();
        let q_end = 12 + encoded_name_len("a.b.ip6.arpa");
        bad[q_end + 1] = 1; // QTYPE A instead of PTR
        assert!(parse_ptr_response(&bad, 0x1234, "a.b.ip6.arpa").is_none());
    }

    #[test]
    fn rejects_truncated_records_and_oversized_rdlength() {
        let resp = question_and_answer("a.b.ip6.arpa", "router.lan");
        let mut cut = resp.clone();
        cut.truncate(cut.len() - 6); // cut inside the answer RDATA
        assert!(parse_ptr_response(&cut, 0x1234, "a.b.ip6.arpa").is_none());

        let mut big = resp.clone();
        let rdlen_off = 12 + encoded_name_len("a.b.ip6.arpa") + 4 + 2 + 8;
        big[rdlen_off] = 0xFF; // RDLENGTH 65535: runs past the packet
        big[rdlen_off + 1] = 0xFF;
        assert!(parse_ptr_response(&big, 0x1234, "a.b.ip6.arpa").is_none());
    }

    #[test]
    fn rejects_ptr_name_crossing_rdlength() {
        let resp = question_and_answer("a.b.ip6.arpa", "router.lan");
        let mut small = resp.clone();
        let rdlen_off = 12 + encoded_name_len("a.b.ip6.arpa") + 4 + 2 + 8;
        small[rdlen_off] = 0;
        small[rdlen_off + 1] = 2; // declared bound shorter than the encoded name
        assert!(parse_ptr_response(&small, 0x1234, "a.b.ip6.arpa").is_none());
    }

    #[test]
    fn rejects_compression_pointer_crossing_ptr_rdlength() {
        let mut response = question_and_answer("a.b.ip6.arpa", "router.lan");
        let rdata_start = 12 + encoded_name_len("a.b.ip6.arpa") + 4 + 2 + 10;
        response[rdata_start - 2] = 0;
        response[rdata_start - 1] = 1; // only one byte declared, pointer needs two
        response.splice(rdata_start.., [0xC0, 0x0C]);
        // Keep the full pointer in the packet: only the RR's RDLENGTH is short.
        assert!(parse_ptr_response(&response, 0x1234, "a.b.ip6.arpa").is_none());
    }

    #[test]
    fn rejects_compression_pointers_outside_packet_and_loops() {
        let resp = question_and_answer("a.b.ip6.arpa", "router.lan");
        let q_end = 12 + encoded_name_len("a.b.ip6.arpa") + 4;
        let mut outside = resp.clone();
        outside[q_end] = 0xC0;
        outside[q_end + 1] = 0xFF; // pointer target past the packet
        assert!(parse_ptr_response(&outside, 0x1234, "a.b.ip6.arpa").is_none());
        let mut looped = resp.clone();
        looped[q_end] = 0xC0;
        looped[q_end + 1] = q_end as u8; // pointer that targets itself
        assert!(parse_ptr_response(&looped, 0x1234, "a.b.ip6.arpa").is_none());
    }

    #[test]
    fn parses_scutil_dns_output() {
        let output = "resolver #1\n  nameserver[0] : 192.168.1.1\n  nameserver[1] : fe80::1\n  nameserver[2] : 192.168.1.1\n  if_index : 6\n";
        assert_eq!(
            resolvers_from_scutil(output),
            vec!["192.168.1.1:53".to_string(), "[fe80::1]:53".to_string()],
        );
    }

    #[test]
    fn resolver_endpoints_format_both_address_families() {
        assert_eq!(
            resolver_endpoint("192.0.2.53").as_deref(),
            Some("192.0.2.53:53")
        );
        assert_eq!(
            resolver_endpoint("2001:db8::53").as_deref(),
            Some("[2001:db8::53]:53")
        );
        assert_eq!(resolver_endpoint("not-an-ip"), None);
    }

    #[test]
    fn compressed_owner_with_inline_label_advances_past_pointer() {
        let mut response = question_and_answer("a.b.ip6.arpa", "router.lan");
        let owner_start = 12 + encoded_name_len("a.b.ip6.arpa") + 4;
        // Encode "a" inline, then point at the question's "b.ip6.arpa".
        // The encoded owner consumes four bytes; the decoder must return the
        // byte immediately after the pointer, not owner_start.
        response.splice(owner_start..owner_start + 2, [1, b'a', 0xC0, 0x0E]);
        assert_eq!(
            parse_ptr_response(&response, 0x1234, "a.b.ip6.arpa").as_deref(),
            Some("router.lan")
        );
    }

    #[test]
    fn ignores_non_ptr_answers() {
        let name = "x.ip6.arpa";
        let mut resp = question_and_answer(name, "host.lan");
        // locate the answer section: header (12) + question name + qtype/qclass
        let mut name_len = 0usize;
        for label in name.split('.') {
            name_len += 1 + label.len();
        }
        let qd_end = 12 + name_len + 1 + 4; // +root label, +QTYPE/QCLASS
        // flip the answer type to A (1)
        resp[qd_end] = 0;
        resp[qd_end + 1] = 1;
        assert_eq!(parse_ptr_response(&resp, 0x1234, name), None);
    }

    #[test]
    fn tolerates_garbage_and_truncation() {
        assert_eq!(parse_ptr_response(&[], 1, "a.ip6.arpa"), None);
        assert_eq!(parse_ptr_response(&[0; 5], 1, "a.ip6.arpa"), None);
        // A query, not a response: QR bit unset.
        assert_eq!(
            parse_ptr_response(&build_ptr_query(1, "a.ip6.arpa"), 1, "a.ip6.arpa"),
            None
        );
    }

    #[test]
    fn read_name_guards_pointer_loops() {
        // name pointer that points back at itself
        let bytes = [0xC0, 0x00, 0xC0, 0x00];
        assert_eq!(read_name(&bytes, 0, None), None);
    }
    #[test]
    fn parses_pointer_at_question_start() {
        // Regression guard for the pointer decode bug: a 2-byte compression
        // pointer's offset is ((len & 0x3F) << 8) | next byte — not two full
        // offset bytes. [0xC0, 0x0C] must land on offset 12 (question start).
        let resp = question_and_answer("a.b.ip6.arpa", "router.lan");
        assert_eq!(
            read_name(&resp, 30, None),
            Some(("a.b.ip6.arpa".to_string(), 32))
        );
    }
}
