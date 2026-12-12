// Device intelligence that needs no extra dependencies: reverse DNS (PTR),
// ARP-table MAC lookup, and Wake-on-LAN magic packets.
//
// Everything here is best-effort: failures degrade to None/empty results
// rather than aborting a scan.

use std::net::{IpAddr, Ipv4Addr, SocketAddr, UdpSocket};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

const RESOLV_CONF: &str = "/etc/resolv.conf";
const HOSTS_FILE: &str = "/etc/hosts";
const ARP_PROC: &str = "/proc/net/arp";
const DNS_TIMEOUT: Duration = Duration::from_millis(600);

/// Look up a hostname in /etc/hosts (instant, no network involved).
fn hostname_from_hosts_file(ip: &str) -> Option<String> {
    let content = std::fs::read_to_string(HOSTS_FILE).ok()?;
    for line in content.lines() {
        let comment_free = line.split('#').next().unwrap_or("");
        let trimmed = comment_free.trim();
        if trimmed.is_empty() {
            continue;
        }
        let mut fields = trimmed.split_whitespace();
        let addr = fields.next()?;
        if addr != ip {
            continue;
        }
        // The first alias that isn't a localhost variant is the best guess.
        for alias in fields {
            if !alias.starts_with("localhost") {
                return Some(alias.to_string());
            }
        }
        return None;
    }
    None
}

/// Reverse-DNS name for an IPv4 address, e.g. "168.192.in-addr.arpa" style.
fn reverse_arpa(ip: Ipv4Addr) -> String {
    let o = ip.octets();
    format!("{}.{}.{}.{}.in-addr.arpa", o[3], o[2], o[1], o[0])
}

/// Read the first nameserver address from /etc/resolv.conf.
fn local_resolver() -> Option<Ipv4Addr> {
    let content = std::fs::read_to_string(RESOLV_CONF).ok()?;
    for line in content.lines() {
        if let Some(rest) = line.strip_prefix("nameserver") {
            if let Ok(ip) = rest.trim().parse::<Ipv4Addr>() {
                return Some(ip);
            }
        }
    }
    None
}

/// Append a DNS-encoded name (length-prefixed labels, zero terminator).
fn encode_dns_name(name: &str, buf: &mut Vec<u8>) {
    for label in name.split('.') {
        if label.is_empty() {
            continue;
        }
        buf.push(label.len() as u8);
        buf.extend_from_slice(label.as_bytes());
    }
    buf.push(0);
}

/// Decode a DNS name starting at `pos`, following compression pointers.
/// Returns the decoded name plus the position just past the *original*
/// occurrence (so callers can keep walking the record stream).
fn read_dns_name(packet: &[u8], pos: usize) -> Option<(String, usize)> {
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
            return None;
        }
        labels.push(String::from_utf8_lossy(&packet[cursor + 1..end]).into_owned());
        cursor = end;
    }

    Some((labels.join("."), end_pos))
}

/// Send a PTR query for `ip` to the local resolver and return the first answer.
fn reverse_dns(ip: Ipv4Addr) -> Option<String> {
    let resolver = local_resolver()?;
    let socket = UdpSocket::bind("0.0.0.0:0").ok()?;
    socket.set_read_timeout(Some(DNS_TIMEOUT)).ok()?;

    // Standard recursive query: random-ish ID, recursion-desired flags, one question.
    let id = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.subsec_nanos() as u16)
        .unwrap_or(0x1234);
    let mut packet = Vec::with_capacity(64);
    packet.extend_from_slice(&id.to_be_bytes());
    packet.extend_from_slice(&[0x01, 0x00]); // flags: recursion desired
    packet.extend_from_slice(&[0x00, 0x01]); // QDCOUNT = 1
    packet.extend_from_slice(&[0x00, 0x00]); // ANCOUNT
    packet.extend_from_slice(&[0x00, 0x00]); // NSCOUNT
    packet.extend_from_slice(&[0x00, 0x00]); // ARCOUNT
    encode_dns_name(&reverse_arpa(ip), &mut packet);
    packet.extend_from_slice(&[0x00, 0x0C]); // QTYPE = PTR
    packet.extend_from_slice(&[0x00, 0x01]); // QCLASS = IN

    socket
        .send_to(&packet, SocketAddr::new(IpAddr::V4(resolver), 53))
        .ok()?;

    let mut response = [0u8; 1500];
    // This socket is not connected: recv() would fail with ENOTCONN on
    // platforms such as Linux. Receive the datagram explicitly and reject
    // replies from any endpoint other than the resolver we queried.
    let (len, source) = socket.recv_from(&mut response).ok()?;
    if source != SocketAddr::new(IpAddr::V4(resolver), 53) {
        return None;
    }
    parse_ptr_response(&response[..len])
}

/// Extract the first PTR answer name from a raw DNS response packet.
fn parse_ptr_response(packet: &[u8]) -> Option<String> {
    if packet.len() < 12 {
        return None;
    }
    let ancount = u16::from_be_bytes([packet[6], packet[7]]) as usize;
    if ancount == 0 {
        return None;
    }

    // Skip the echoed question section (name + QTYPE + QCLASS).
    let (_, mut pos) = read_dns_name(packet, 12)?;
    pos += 4;

    for _ in 0..ancount.min(8) {
        let (name, after_name) = read_dns_name(packet, pos)?;
        pos = after_name;
        if pos + 10 > packet.len() {
            return None;
        }
        let rtype = u16::from_be_bytes([packet[pos], packet[pos + 1]]);
        let rdlength = u16::from_be_bytes([packet[pos + 8], packet[pos + 9]]) as usize;
        pos += 10;
        if rtype == 12 {
            // PTR rdata is itself a domain name.
            let (ptr_name, _) = read_dns_name(packet, pos)?;
            let trimmed = ptr_name.trim_end_matches('.');
            if !trimmed.is_empty() && !name.is_empty() {
                return Some(trimmed.to_string());
            }
        }
        pos += rdlength;
    }
    None
}

/// Best-effort hostname for an address: /etc/hosts first, then reverse DNS.
pub fn resolve_hostname(ip: Ipv4Addr) -> Option<String> {
    hostname_from_hosts_file(&ip.to_string()).or_else(|| reverse_dns(ip))
}

/// Parse /proc/net/arp into an IP -> MAC map. Linux only; empty elsewhere.
/// Entries that never resolved (all-zero hardware address) are skipped.
pub fn read_arp_macs() -> std::collections::HashMap<String, String> {
    let mut map = std::collections::HashMap::new();
    let Ok(content) = std::fs::read_to_string(ARP_PROC) else {
        return map;
    };
    for line in content.lines().skip(1) {
        let fields: Vec<&str> = line.split_whitespace().collect();
        if fields.len() < 6 {
            continue;
        }
        let mac = fields[3];
        if mac == "00:00:00:00:00" {
            continue;
        }
        map.insert(fields[0].to_string(), mac.to_lowercase());
    }
    map
}

/// Parse "aa:bb:cc:dd:ee:ff", "aa-bb-cc-dd-ee-ff" or "aabbccddeeff".
fn parse_mac(input: &str) -> Result<[u8; 6], String> {
    let cleaned: String = input
        .chars()
        .filter(|c| !matches!(c, ':' | '-' | ' '))
        .collect();
    if cleaned.len() != 12 {
        return Err(format!("'{input}' is not a MAC address"));
    }
    let mut bytes = [0u8; 6];
    for (i, byte) in bytes.iter_mut().enumerate() {
        *byte = u8::from_str_radix(&cleaned[i * 2..i * 2 + 2], 16)
            .map_err(|_| format!("'{input}' is not a valid MAC address"))?;
    }
    Ok(bytes)
}

/// Send a Wake-on-LAN magic packet (6x 0xFF then the target MAC x16) to the
/// broadcast address. Best-effort on a flat LAN; routers will not forward it.
pub fn send_wol(mac: &str) -> Result<(), String> {
    let mac_bytes = parse_mac(mac)?;
    let mut packet = vec![0xFFu8; 6];
    for _ in 0..16 {
        packet.extend_from_slice(&mac_bytes);
    }
    let socket = UdpSocket::bind("0.0.0.0:0").map_err(|e| e.to_string())?;
    socket.set_broadcast(true).map_err(|e| e.to_string())?;
    socket
        .send_to(&packet, "255.255.255.255:9")
        .map_err(|e| format!("Failed to send magic packet: {e}"))?;
    Ok(())
}

/// Small built-in OUI prefix table (first three bytes of a MAC address, uppercase hex
/// with colons) covering the most common home-network vendors. Only widely verified
/// entries are included; unknown prefixes return None rather than a guess. The table is
/// deliberately small and easy to extend — an unlisted vendor shows nothing, which is
/// better than a wrong attribution.
const OUI_TABLE: &[(&str, &str)] = &[
    ("00:03:93", "Apple"),                      // verified via IEEE registry lookups
    ("00:E0:4C", "Realtek Semiconductor"),     // verified via IEEE registry lookups
    ("00:0C:29", "VMware"),                     // widely documented VMware prefix
    ("08:00:27", "Oracle VirtualBox"),          // widely documented VirtualBox prefix
    ("00:15:5D", "Microsoft"),                  // widely documented Microsoft prefix
];

/// Best-effort vendor attribution from a MAC address's OUI (first three bytes).
/// Returns None for unknown or unparseable addresses — never a guess.
pub fn vendor_for_mac(mac: &str) -> Option<String> {
    let cleaned: String = mac
        .chars()
        .filter(|c| c.is_ascii_hexdigit())
        .collect::<String>()
        .to_uppercase();
    if cleaned.len() < 6 {
        return None;
    }
    let prefix = &cleaned[..6];
    for (oui, vendor) in OUI_TABLE {
        let oui_hex: String = oui.chars().filter(|c| c.is_ascii_hexdigit()).collect::<String>().to_uppercase();
        if oui_hex == prefix {
            return Some(vendor.to_string());
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn encodes_and_decodes_dns_names() {
        let mut buf = Vec::new();
        encode_dns_name("1.1.168.192.in-addr.arpa", &mut buf);
        assert_eq!(buf[0], 1); // "1"
        assert_eq!(&buf[1..2], b"1");
        let (name, end) = read_dns_name(&buf, 0).unwrap();
        assert_eq!(name, "1.1.168.192.in-addr.arpa");
        assert_eq!(end, buf.len());
    }

    #[test]
    fn parses_synthetic_ptr_response() {
        // Build: header + question(3www) + answer with compression pointer.
        let mut p: Vec<u8> = vec![0xAB, 0xCD, 0x81, 0x80, 0x00, 0x01, 0x00, 0x01, 0, 0, 0, 0];
        p.extend_from_slice(&[3, b'w', b'w', b'w', 0]); // question name "www"
        p.extend_from_slice(&[0, 12, 0, 1]); // QTYPE PTR, QCLASS IN
        p.extend_from_slice(&[0xC0, 0x0C]); // answer name: pointer to offset 12
        p.extend_from_slice(&[0, 12, 0, 1]); // TYPE PTR, CLASS IN
        p.extend_from_slice(&[0, 0, 0x3C, 0x00]); // TTL 60
        // rdata: "host" + "lan", i.e. 4+1+3+1 = 9 bytes
        p.extend_from_slice(&[0, 9]); // RDLENGTH 9
        p.extend_from_slice(&[4, b'h', b'o', b's', b't', 3, b'l', b'a', b'n', 0]);

        // The returned name is the PTR rdata ("host.lan"), not the question name.
        let name = parse_ptr_response(&p).expect("should parse PTR answer");
        assert_eq!(name, "host.lan");
    }

    #[test]
    fn rejects_truncated_responses() {
        assert!(parse_ptr_response(&[0; 4]).is_none());
        // Valid header but ANCOUNT = 0.
        let p: Vec<u8> = vec![0, 0, 0x81, 0x80, 0, 1, 0, 0, 0, 0, 0, 0];
        assert!(parse_ptr_response(&p).is_none());
    }

    #[test]
    fn parses_mac_variants() {
        assert_eq!(parse_mac("AA:BB:CC:DD:EE:FF").unwrap(), [0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF]);
        assert_eq!(parse_mac("aa-bb-cc-dd-ee-ff").unwrap(), [0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF]);
        assert_eq!(parse_mac("aabbccddeeff").unwrap(), [0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF]);
        assert!(parse_mac("not-a-mac").is_err());
        assert!(parse_mac("gg:hh").is_err());
    }

    #[test]
    fn builds_reverse_arpa() {
        assert_eq!(reverse_arpa(Ipv4Addr::new(192, 168, 1, 30)), "30.1.168.192.in-addr.arpa");
    }

    #[test]
    fn maps_known_oui_prefixes() {
        assert_eq!(vendor_for_mac("00:03:93:aa:bb:cc"), Some("Apple".to_string()));
        assert_eq!(vendor_for_mac("00-e0-4c-11-22-33"), Some("Realtek Semiconductor".to_string()));
        assert_eq!(vendor_for_mac("000C29AABBCCDD"), Some("VMware".to_string()));
        assert_eq!(vendor_for_mac("08:00:27:aa:bb:cc"), Some("Oracle VirtualBox".to_string()));
        assert_eq!(vendor_for_mac("00:15:5d:aa:bb:cc"), Some("Microsoft".to_string()));
    }

    #[test]
    fn rejects_unknown_or_short_macs() {
        assert_eq!(vendor_for_mac("ff:ff:ff:aa:bb:cc"), None);
        assert_eq!(vendor_for_mac("00:03:93"), Some("Apple".to_string())); // short input still matches prefix
        assert_eq!(vendor_for_mac("not-a-mac"), None);
        assert_eq!(vendor_for_mac(""), None);
    }
}
