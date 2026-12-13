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

/// Fallback resolvers tried when `/etc/resolv.conf` yields nothing usable
/// (e.g. on non-Linux hosts). The stub resolver first, then a public one.
const FALLBACK_RESOLVERS: [&str; 2] = ["127.0.0.53:53", "8.8.8.8:53"];

/// Read up to two nameserver addresses from `/etc/resolv.conf`.
pub fn resolvconf_servers() -> Vec<String> {
    let Ok(text) = std::fs::read_to_string("/etc/resolv.conf") else {
        return Vec::new();
    };
    let mut servers = Vec::new();
    for line in text.lines() {
        if let Some(rest) = line.strip_prefix("nameserver") {
            let ip = rest.trim().to_string();
            if !ip.is_empty() {
                servers.push(format!("{ip}:53"));
                if servers.len() == 2 {
                    break;
                }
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

/// Parse a DNS response and return the first PTR RDATA label, if any.
/// Handles name compression (two-byte pointers) as required by RFC 1035 §4.1.4.
pub fn parse_ptr_response(bytes: &[u8]) -> Option<String> {
    if bytes.len() < 12 {
        return None;
    }
    let qdcount = u16::from_be_bytes([bytes[4], bytes[5]]) as usize;
    let ancount = u16::from_be_bytes([bytes[6], bytes[7]]) as usize;
    let mut pos = 12usize;

    // Skip the question section (one or more QNAMEs).
    for _ in 0..qdcount {
        pos = skip_name(bytes, pos)?;
        pos += 4; // QTYPE + QCLASS
    }

    for _ in 0..ancount {
        pos = skip_name(bytes, pos)?;
        if pos + 10 > bytes.len() {
            return None;
        }
        let rtype = u16::from_be_bytes([bytes[pos], bytes[pos + 1]]);
        let rdlength = u16::from_be_bytes([bytes[pos + 8], bytes[pos + 9]]) as usize;
        pos += 10;
        if rtype == QTYPE_PTR {
            if pos + rdlength > bytes.len() {
                return None;
            }
            return read_name(bytes, pos);
        }
        pos += rdlength;
    }
    None
}

/// Advance past a (possibly compressed) DNS name starting at `pos`.
fn skip_name(bytes: &[u8], mut pos: usize) -> Option<usize> {
    loop {
        if pos >= bytes.len() {
            return None;
        }
        let len = bytes[pos] as usize;
        if len == 0 {
            return Some(pos + 1);
        }
        if len & 0xC0 == 0xC0 {
            // compression pointer: this label ends the name
            return Some(pos + 2);
        }
        pos += 1 + len;
    }
}

/// Decode a DNS name at `pos`, following compression pointers.
fn read_name(bytes: &[u8], start: usize) -> Option<String> {
    let mut pos = start;
    let mut labels: Vec<String> = Vec::new();
    let mut jumps = 0usize;
    loop {
        if pos >= bytes.len() {
            return None;
        }
        let len = bytes[pos] as usize;
        if len == 0 {
            break;
        }
        if len & 0xC0 == 0xC0 {
            if pos + 2 > bytes.len() {
                return None;
            }
            let offset = usize::from(u16::from_be_bytes([bytes[pos + 1], bytes[pos + 2]]));
            pos = offset;
            jumps += 1;
            if jumps > 32 {
                return None; // malformed pointer loop guard
            }
            continue;
        }
        if pos + 1 + len > bytes.len() {
            return None;
        }
        labels.push(String::from_utf8_lossy(&bytes[pos + 1..pos + 1 + len]).into_owned());
        pos += 1 + len;
    }
    if labels.is_empty() {
        return None;
    }
    Some(labels.join("."))
}

/// Look up the PTR record for `name` via UDP DNS. Tries each resolver in
/// turn; returns the first successful answer or None on timeout/error.
pub async fn ptr_lookup(name: &str, timeout: Duration) -> Option<String> {
    let mut servers = resolvconf_servers();
    servers.extend(FALLBACK_RESOLVERS.iter().map(|s| s.to_string()));
    let query = build_ptr_query(rand_id(), name);
    for server in servers {
        let socket = match tokio::net::UdpSocket::bind("0.0.0.0:0").await {
            Ok(s) => s,
            Err(_) => continue,
        };
        if socket.connect(&server).await.is_err() {
            continue;
        }
        if socket.send(&query).await.is_err() {
            continue;
        }
        let mut buf = [0u8; 2048];
        let received = tokio::time::timeout(timeout, socket.recv(&mut buf)).await;
        if let Ok(Ok(n)) = received {
            if let Some(host) = parse_ptr_response(&buf[..n]) {
                return Some(host);
            }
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
        // patch ancount to 1
        out[6] = 0;
        out[7] = 1;
        // answer: pointer to question name (offset 12), type PTR, class IN,
        // TTL 300, rdlength, then the decoded name.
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

    #[test]
    fn parses_compressed_ptr_answer() {
        let resp = question_and_answer("a.b.ip6.arpa", "router.lan");
        assert_eq!(parse_ptr_response(&resp).as_deref(), Some("router.lan"));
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
        assert_eq!(parse_ptr_response(&resp), None);
    }

    #[test]
    fn tolerates_garbage_and_truncation() {
        assert_eq!(parse_ptr_response(&[]), None);
        assert_eq!(parse_ptr_response(&[0; 5]), None);
        assert_eq!(parse_ptr_response(&build_ptr_query(1, "a.ip6.arpa")), None); // no answers
    }

    #[test]
    fn read_name_guards_pointer_loops() {
        // name pointer that points back at itself
        let bytes = [0xC0, 0x00, 0xC0, 0x00];
        assert_eq!(read_name(&bytes, 0), None);
    }
}
