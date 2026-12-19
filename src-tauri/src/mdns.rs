//! Read-only mDNS / DNS-SD device discovery (issue #46).
//!
//! This module is deliberately dependency-free, mirroring [`crate::discovery`]:
//! the wire-format parsing core is pure and fully unit-tested on every host,
//! while the socket listener is a best-effort, time-bounded probe. Nothing here
//! ever answers or advertises — we only send one standard service query and
//! listen for what the LAN volunteers.
//!
//! Wire format reference: RFC 1035 (messages + compression pointers),
//! RFC 6762 (mDNS specifics). Multicast group 224.0.0.251, port 5353.

use std::io;
use std::net::{Ipv4Addr, UdpSocket};
use std::time::{Duration, Instant};

pub const MDNS_GROUP_V4: Ipv4Addr = Ipv4Addr::new(224, 0, 0, 251);
pub const MDNS_PORT: u16 = 5353;

/// Upper bound for one datagram. RFC 1035 legacy limit is 512 bytes; modern
/// stacks announce with EDNS sizes well beyond that, so allow jumbo frames.
const MAX_DATAGRAM: usize = 9000;

/// Safety valve so a chatty LAN cannot grow the result without bound.
pub const MAX_RECORDS: usize = 512;

/// Per-recv read timeout; the listen loop re-checks the deadline each round.
const RECV_SLICE: Duration = Duration::from_millis(250);

/// DNS record type numbers we care about (kept as constants for tests/readers).
pub const RECORD_TYPE_A: u16 = 1;
pub const RECORD_TYPE_PTR: u16 = 12;

#[derive(Clone, Debug, PartialEq)]
pub struct MdnsRecord {
    /// Decoded owner name, dot-joined, no trailing dot (e.g. `macbook.local`).
    pub name: String,
    pub record_type: u16,
    pub ttl: u32,
    /// Raw rdata bytes, exactly as they appear on the wire.
    pub rdata: Vec<u8>,
}

impl MdnsRecord {
    /// The IPv4 address carried by an A record, if this is one.
    pub fn a_record_ip(&self) -> Option<Ipv4Addr> {
        if self.record_type == RECORD_TYPE_A && self.rdata.len() == 4 {
            Some(Ipv4Addr::new(
                self.rdata[0],
                self.rdata[1],
                self.rdata[2],
                self.rdata[3],
            ))
        } else {
            None
        }
    }
}

/// True for `.local` names that designate actual hosts rather than service
/// instance/service-type labels (`_airplay._tcp.local`, `_services._dns-sd._udp.local`).
pub fn is_host_name(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    if !lower.ends_with(".local") || lower == ".local" {
        return false;
    }
    // Service labels and instances always start with an underscore-prefixed label.
    !lower.starts_with('_') && !lower.contains("._")
}

/// Decode a DNS name at `pos`, following compression pointers (RFC 1035 §4.1.4).
/// Returns the decoded name plus the position just past the *original*
/// occurrence so callers can keep walking the record stream. Pointer loops are
/// rejected by a hop guard; reserved label types are rejected outright.
fn read_name(packet: &[u8], pos: usize) -> Option<(String, usize)> {
    let mut labels: Vec<String> = Vec::new();
    let mut end_pos = pos;
    let mut jumped = false;
    let mut cursor = pos;
    let mut hops = 0usize;

    loop {
        let byte = *packet.get(cursor)? as usize;
        if byte == 0 {
            if !jumped {
                end_pos = cursor + 1;
            }
            break;
        }
        if byte & 0xC0 == 0xC0 {
            // Compression pointer: low 6 bits of this byte plus the next one.
            let next = *packet.get(cursor + 1)? as usize;
            let offset = ((byte & 0x3F) << 8) | next;
            if !jumped {
                end_pos = cursor + 2;
            }
            hops += 1;
            if hops > 8 {
                return None; // pointer loop guard
            }
            cursor = offset;
            jumped = true;
            continue;
        }
        if byte & 0xC0 != 0 {
            return None; // reserved label types are not text names
        }
        let end = cursor.checked_add(1 + byte)?;
        if end > packet.len() {
            return None; // label runs past the packet
        }
        labels.push(String::from_utf8_lossy(&packet[cursor + 1..end]).into_owned());
        cursor = end;
    }

    Some((labels.join("."), end_pos))
}

fn u16_at(packet: &[u8], i: usize) -> Option<u16> {
    Some(u16::from_be_bytes([*packet.get(i)?, *packet.get(i + 1)?]))
}

/// Parse the resource-record sections of an mDNS message into raw records.
/// Questions are skipped (their names may use compression, so they go through
/// the same guarded reader); NS and additional sections share the record
/// layout and are parsed too — callers filter by type. Malformed packets
/// return `None` rather than panicking; nothing in here trusts the wire.
pub fn parse_mdns_records(packet: &[u8]) -> Option<Vec<MdnsRecord>> {
    if packet.len() < 12 {
        return None;
    }
    let qd = u16_at(packet, 4)? as usize;
    let an = u16_at(packet, 6)? as usize;
    let ns = u16_at(packet, 8)? as usize;
    let ar = u16_at(packet, 10)? as usize;

    let mut pos = 12usize;

    // Question section: qname + qtype(2) + qclass(2).
    for _ in 0..qd {
        let (_, next) = read_name(packet, pos)?;
        pos = next.checked_add(4)?;
        if pos > packet.len() {
            return None;
        }
    }

    let mut records = Vec::new();
    let rr_total = an.saturating_add(ns).saturating_add(ar);
    for _ in 0..rr_total {
        let (name, next) = read_name(packet, pos)?;
        // Fixed RR tail: type(2) + class(2) + ttl(4) + rdlength(2) = 10 bytes.
        if next
            .checked_add(10)
            .map_or(true, |tail| tail > packet.len())
        {
            return None;
        }
        let record_type = u16_at(packet, next)?;
        let ttl = u32::from_be_bytes([
            *packet.get(next + 4)?,
            *packet.get(next + 5)?,
            *packet.get(next + 6)?,
            *packet.get(next + 7)?,
        ]);
        let rd_len = u16_at(packet, next + 8)? as usize;
        let data_start = next.checked_add(10)?;
        let data_end = data_start.checked_add(rd_len)?;
        if data_end > packet.len() {
            return None;
        }
        records.push(MdnsRecord {
            name,
            record_type,
            ttl,
            rdata: packet[data_start..data_end].to_vec(),
        });
        pos = data_end;
        if records.len() >= MAX_RECORDS {
            break; // absurd declared counts: stop early, keep what we parsed
        }
    }

    Some(records)
}

/// Derive `(ip, hostname)` candidates from parsed records: every A record whose
/// owner is a plausible `.local` host name. Duplicate IPs collapse to the first
/// hostname seen; insertion order is preserved.
pub fn derive_hosts(records: &[MdnsRecord]) -> Vec<(String, String)> {
    let mut out: Vec<(String, String)> = Vec::new();
    for record in records {
        let Some(ip) = record.a_record_ip() else {
            continue;
        };
        if !is_host_name(&record.name) {
            continue;
        }
        // Strip the trailing ".local" (already lowercase-stripped check passed).
        let hostname = record.name[..record.name.len() - ".local".len()].to_string();
        if hostname.is_empty() || hostname.chars().any(|c| c == '_') {
            continue;
        }
        if !out
            .iter()
            .any(|(existing_ip, _)| existing_ip == &ip.to_string())
        {
            out.push((ip.to_string(), hostname));
        }
    }
    out
}

/// Build a standard "what services exist on this LAN?" PTR query for
/// `_services._dns-sd._udp.local` (RFC 6762 §8.4 / DNS-SD discovery).
pub fn build_service_query(query_id: u16) -> Vec<u8> {
    let mut packet = Vec::with_capacity(64);
    packet.extend_from_slice(&query_id.to_be_bytes());
    // Flags 0x0000: standard query, no truncation/recursion bits.
    packet.extend_from_slice(&[0x00, 0x00]);
    // qdcount=1, ancount=nscount=arcount=0.
    packet.extend_from_slice(&[0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00]);
    for label in ["_services", "_dns-sd", "_udp", "local"] {
        packet.push(label.len() as u8);
        packet.extend_from_slice(label.as_bytes());
    }
    packet.push(0x00); // root label
    packet.extend_from_slice(&RECORD_TYPE_PTR.to_be_bytes()); // qtype PTR
    packet.extend_from_slice(&[0x00, 0x01]); // qclass IN
    packet
}

/// Time-bounded best-effort mDNS listen: join the multicast group, send one
/// service query, then collect records until the deadline. Bind/join failures
/// and socket errors simply end the listen early — discovery is opt-in and
/// never blocks or fails the caller's scan. Returns at most [`MAX_RECORDS`].
pub fn listen_mdns(listen_for: Duration) -> Vec<MdnsRecord> {
    let socket = match UdpSocket::bind("0.0.0.0:0") {
        Ok(socket) => socket,
        Err(_) => return Vec::new(),
    };
    // Best-effort group join; restricted platforms just won't see multicast —
    // unicast answers to our source port still arrive.
    let _ = socket.join_multicast_v4(&MDNS_GROUP_V4, &Ipv4Addr::UNSPECIFIED);
    if socket.set_read_timeout(Some(RECV_SLICE)).is_err() {
        return Vec::new();
    }

    // One probe: query id from wall-clock nanos (varies enough between scans).
    let query_id = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| (d.subsec_nanos() & 0xFFFF) as u16)
        .unwrap_or(0x1234);
    let _ = socket.send_to(&build_service_query(query_id), (MDNS_GROUP_V4, MDNS_PORT));

    let deadline = Instant::now() + listen_for;
    let mut records: Vec<MdnsRecord> = Vec::new();
    let mut buf = [0u8; MAX_DATAGRAM];

    while Instant::now() < deadline && records.len() < MAX_RECORDS {
        match socket.recv_from(&mut buf) {
            Ok((len, _sender)) => {
                if let Some(parsed) = parse_mdns_records(&buf[..len]) {
                    records.extend(parsed);
                }
                // Unparseable datagrams are silently skipped.
            }
            Err(err) => match err.kind() {
                io::ErrorKind::WouldBlock
                | io::ErrorKind::TimedOut
                | io::ErrorKind::Interrupted
                // Windows delivers ICMP "port unreachable" from the multicast
                // send as a connection reset on the next recv.
                | io::ErrorKind::ConnectionRefused => continue,
                _ => break, // real socket error: end the listen quietly
            },
        }
    }

    records.truncate(MAX_RECORDS);
    records
}

#[cfg(test)]
mod tests {
    use super::*;

    fn name_wire(name: &str) -> Vec<u8> {
        let mut out = Vec::new();
        for label in name.split('.') {
            if label.is_empty() {
                continue;
            }
            out.push(label.len() as u8);
            out.extend_from_slice(label.as_bytes());
        }
        out.push(0);
        out
    }

    fn header(qd: u16, an: u16) -> Vec<u8> {
        let mut p = vec![0xAB, 0xCD]; // query id
        p.extend_from_slice(&[0x00, 0x00]); // flags
        p.extend_from_slice(&qd.to_be_bytes());
        p.extend_from_slice(&an.to_be_bytes());
        p.extend_from_slice(&[0, 0, 0, 0]); // nscount, arcount
        p
    }

    #[test]
    fn parses_a_record_with_compressed_name() {
        // Question: PTR _services._dns-sd._udp.local (echoed back by responders).
        let mut packet = header(1, 1);
        packet.extend_from_slice(&name_wire("_services._dns-sd._udp.local"));
        packet.extend_from_slice(&RECORD_TYPE_PTR.to_be_bytes());
        packet.extend_from_slice(&[0x00, 0x01]); // qclass IN

        // Answer: owner name via pointer to offset 12, type A, TTL 120, rdata 4 bytes.
        packet.push(0xC0);
        packet.push(12);
        packet.extend_from_slice(&RECORD_TYPE_A.to_be_bytes());
        packet.extend_from_slice(&[0x00, 0x01]); // class IN
        packet.extend_from_slice(&120u32.to_be_bytes());
        packet.extend_from_slice(&4u16.to_be_bytes());
        packet.extend_from_slice(&[192, 168, 1, 42]);

        let records = parse_mdns_records(&packet).expect("valid packet");
        assert_eq!(records.len(), 1);
        let rec = &records[0];
        assert_eq!(rec.name, "_services._dns-sd._udp.local");
        assert_eq!(rec.record_type, RECORD_TYPE_A);
        assert_eq!(rec.ttl, 120);
        assert_eq!(rec.a_record_ip(), Some(Ipv4Addr::new(192, 168, 1, 42)));
    }

    #[test]
    fn parses_plain_owner_name_without_pointer() {
        let mut packet = header(0, 1);
        packet.extend_from_slice(&name_wire("macbook.local"));
        packet.extend_from_slice(&RECORD_TYPE_A.to_be_bytes());
        packet.extend_from_slice(&[0x80, 0x01]); // class IN + cache-flush bit
        packet.extend_from_slice(&30u32.to_be_bytes());
        packet.extend_from_slice(&4u16.to_be_bytes());
        packet.extend_from_slice(&[10, 0, 0, 7]);

        let records = parse_mdns_records(&packet).expect("valid packet");
        assert_eq!(records.len(), 1);
        assert_eq!(records[0].name, "macbook.local");
        assert_eq!(records[0].a_record_ip(), Some(Ipv4Addr::new(10, 0, 0, 7)));
    }

    #[test]
    fn rejects_truncated_and_overlong_packets() {
        assert_eq!(parse_mdns_records(&[0x00; 11]), None); // short header

        let packet = header(5, 0); // claims five questions that aren't there
        assert_eq!(parse_mdns_records(&packet), None);

        // Answer with rdlength running past the end of the packet.
        let mut packet = header(0, 1);
        packet.extend_from_slice(&name_wire("host.local"));
        packet.extend_from_slice(&RECORD_TYPE_A.to_be_bytes());
        packet.extend_from_slice(&[0x00, 0x01]);
        packet.extend_from_slice(&60u32.to_be_bytes());
        packet.extend_from_slice(&99u16.to_be_bytes()); // rdlength 99 with 4 bytes left
        packet.extend_from_slice(&[192, 168, 1, 9]);
        assert_eq!(parse_mdns_records(&packet), None);
    }

    #[test]
    fn rejects_pointer_loops() {
        let mut packet = header(0, 1);
        packet.push(0xC0); // pointer to the second byte…
        packet.push(14);
        packet.push(0xC0); // …which points back at the first: hop guard fires.
        packet.push(12);
        assert_eq!(parse_mdns_records(&packet), None);
    }

    #[test]
    fn host_name_classification() {
        assert!(is_host_name("macbook.local"));
        assert!(is_host_name("MR-LIVINGROOM-TV.local")); // mixed case still fine
        assert!(!is_host_name("_airplay._tcp.local"));
        assert!(!is_host_name("_services._dns-sd._udp.local"));
        assert!(!is_host_name("1.168.192.in-addr.arpa"));
        assert!(!is_host_name("example.com"));
        assert!(!is_host_name(".local"));
    }

    #[test]
    fn derive_hosts_dedupes_and_skips_service_labels() {
        let records = vec![
            // Service-instance A record: owner starts with '_', skipped.
            MdnsRecord {
                name: "_printer._tcp.local".to_string(),
                record_type: RECORD_TYPE_A,
                ttl: 120,
                rdata: vec![192, 168, 1, 30],
            },
            MdnsRecord {
                name: "office-pc.local".to_string(),
                record_type: RECORD_TYPE_A,
                ttl: 120,
                rdata: vec![192, 168, 1, 50],
            },
            // Duplicate IP with a different (SRV target) name: first wins.
            MdnsRecord {
                name: "office-pc.local".to_string(),
                record_type: RECORD_TYPE_A,
                ttl: 120,
                rdata: vec![192, 168, 1, 50],
            },
            // Non-A record: ignored by derivation.
            MdnsRecord {
                name: "nas.local".to_string(),
                record_type: RECORD_TYPE_PTR,
                ttl: 120,
                rdata: vec![0x04, b'_', b'h', b't', b't', b'p', 0x00],
            },
        ];

        let hosts = derive_hosts(&records);
        assert_eq!(
            hosts,
            vec![("192.168.1.50".to_string(), "office-pc".to_string())]
        );
    }

    #[test]
    fn service_query_is_well_formed() {
        let packet = build_service_query(0x2A2A);
        assert_eq!(&packet[0..2], &[0x2A, 0x2A]); // id
        assert_eq!(&packet[4..6], &[0x00, 0x01]); // qdcount = 1
        assert_eq!(&packet[6..8], &[0x00, 0x00]); // no answers/ns/additional
        // The question name must round-trip through the reader.
        let (name, after) = read_name(&packet, 12).expect("question name");
        assert_eq!(name, "_services._dns-sd._udp.local");
        assert_eq!(u16_at(&packet, after), Some(RECORD_TYPE_PTR));
    }
}
