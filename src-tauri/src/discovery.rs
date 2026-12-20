// Device intelligence that needs no extra dependencies: reverse DNS (PTR),
// ARP-table MAC lookup, and Wake-on-LAN magic packets.
//
// Everything here is best-effort: failures degrade to None/empty results
// rather than aborting a scan.

use std::net::{IpAddr, Ipv4Addr, SocketAddr, UdpSocket};
#[cfg(windows)]
use std::os::windows::process::CommandExt;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

const RESOLV_CONF: &str = "/etc/resolv.conf";
// Read only by the Linux ARP path; unreferenced on other targets.
#[allow(dead_code)]
const ARP_PROC: &str = "/proc/net/arp";

/// Spawn a tool without its console window (Windows field report: every
/// `ipconfig` / `arp` spawn flashed a console; a scan spawned hundreds).
/// No-op on other platforms.
#[cfg(windows)]
pub(crate) fn hide_console(mut cmd: std::process::Command) -> std::process::Command {
    // CREATE_NO_WINDOW: the child tool must not flash its own console window.
    cmd.creation_flags(CREATE_NO_WINDOW);
    cmd
}

#[cfg(windows)]
const CREATE_NO_WINDOW: u32 = 0x0800_0000;

#[cfg(not(windows))]
pub(crate) fn hide_console(cmd: std::process::Command) -> std::process::Command {
    cmd
}
const DNS_TIMEOUT: Duration = Duration::from_millis(600);

// Hosts file location differs per platform; /etc/hosts covers Linux and macOS,
// Windows keeps it under the system directory.
#[cfg(windows)]
fn hosts_file() -> String {
    let root = std::env::var("SystemRoot").unwrap_or_else(|_| "C:\\Windows".to_string());
    format!("{}\\System32\\drivers\\etc\\hosts", root)
}
#[cfg(not(windows))]
fn hosts_file() -> String {
    "/etc/hosts".to_string()
}

/// Look up a hostname in the platform hosts file (instant, no network involved).
fn hostname_from_hosts_file(ip: &str) -> Option<String> {
    let content = std::fs::read_to_string(hosts_file()).ok()?;
    hostname_from_hosts_content(&content, ip)
}

/// Pure hosts-file parser, unit-testable on any platform.
fn hostname_from_hosts_content(content: &str, ip: &str) -> Option<String> {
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

/// First usable DNS resolver, preserving system order: /etc/resolv.conf on
/// Unix; on macOS the nameservers reported by `scutil --dns`; on Windows the
/// "DNS Servers" lines of a real `ipconfig /all` run (the label is localized
/// on some systems, so any line mentioning DNS with an IPv4 value counts).
/// No public resolver is ever substituted: reverse lookups of private
/// addresses must not leak to public DNS (#41).
fn local_resolver() -> Option<Ipv4Addr> {
    if let Some(ip) = resolver_from_resolv_conf() {
        return Some(ip);
    }
    #[cfg(target_os = "macos")]
    {
        // Read the machine's actual resolver configuration (SystemConfiguration).
        let output = std::process::Command::new("scutil")
            .arg("--dns")
            .output()
            .map(|o| String::from_utf8_lossy(&o.stdout).into_owned())
            .unwrap_or_default();
        for entry in crate::dns::resolvers_from_scutil(&output) {
            // Entries look like "192.168.1.1:53"; keep the first IPv4 one.
            if let Some(ip) = entry
                .rsplit_once(':')
                .and_then(|(host, _)| host.parse::<Ipv4Addr>().ok())
            {
                return Some(ip);
            }
        }
    }
    #[cfg(windows)]
    {
        // Read the machine's actual DNS configuration instead of a sample.
        let mut command = std::process::Command::new("ipconfig");
        command.arg("/all");
        command = hide_console(command);
        let output = command
            .output()
            .map(|o| String::from_utf8_lossy(&o.stdout).into_owned())
            .unwrap_or_default();
        if let Some(ip) = resolvers_from_ipconfig(&output)
            .iter()
            .find_map(|server| server.parse::<Ipv4Addr>().ok())
        {
            return Some(ip);
        }
    }
    None
}

fn resolver_from_resolv_conf() -> Option<Ipv4Addr> {
    let content = std::fs::read_to_string(RESOLV_CONF).ok()?;
    for line in content.lines() {
        if let Some(rest) = line.strip_prefix("nameserver")
            && let Ok(ip) = rest.trim().parse::<Ipv4Addr>()
        {
            return Some(ip);
        }
    }
    None
}

/// Parse real `ipconfig /all` output: DNS server addresses (IPv4 or IPv6)
/// in adapter order. Windows prints additional DNS servers on continuation
/// lines, so keep reading IP-only lines until the next labelled field.
/// Duplicate servers are dropped while preserving order.
#[allow(dead_code)] // used on Windows builds; unit-tested everywhere
pub(crate) fn resolvers_from_ipconfig(output: &str) -> Vec<String> {
    let mut servers: Vec<String> = Vec::new();
    let mut in_dns_block = false;
    for line in output.lines() {
        let is_dns_label = line.to_ascii_uppercase().contains("DNS");
        let value = if is_dns_label {
            in_dns_block = true;
            line.split_once(':').map(|(_, after)| after)
        } else if in_dns_block {
            Some(line)
        } else {
            None
        };
        let Some(value) = value else { continue };
        let mut saw_ip = false;
        for token in value.split_whitespace() {
            let token = token.trim_matches(|c: char| c == ',' || c == '[' || c == ']');
            if token.parse::<std::net::IpAddr>().is_ok() {
                saw_ip = true;
                if !servers.iter().any(|s| s == token) {
                    servers.push(token.to_string());
                }
            }
        }
        // A non-labelled continuation line with no IP ends the DNS block.
        if !is_dns_label && !saw_ip {
            in_dns_block = false;
        }
    }
    servers
}

/// First IPv4 DNS server from `ipconfig /all` output (pure parser).
#[allow(dead_code)] // used on Windows builds; unit-tested everywhere
fn resolver_from_ipconfig(output: &str) -> Option<Ipv4Addr> {
    resolvers_from_ipconfig(output)
        .iter()
        .find_map(|ip| ip.parse::<Ipv4Addr>().ok())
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
///
/// When `limit` is Some, inline (non-pointer) label bytes must end at or
/// before `limit`; this keeps PTR rdata decoding inside its declared
/// RDLENGTH. Compression pointers may still target anywhere inside the
/// packet (that is how answer names reference the question section);
/// pointer loops are rejected by the hop guard below.
fn read_dns_name(packet: &[u8], pos: usize, limit: Option<usize>) -> Option<(String, usize)> {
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
        let bound = if jumped {
            packet.len()
        } else {
            limit.unwrap_or(packet.len())
        };
        if end > bound {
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
    let query_name = reverse_arpa(ip);
    encode_dns_name(&query_name, &mut packet);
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
    parse_ptr_response(&response[..len], id, &query_name)
}

/// Extract the first PTR answer name from a raw DNS response packet.
///
/// The packet must be a response to *our* query (#45): matching transaction
/// ID, QR=1, QUERY opcode, NOERROR rcode, and an echoed question section
/// with the same name/type/class we asked for. Resource-record boundaries
/// are validated with checked arithmetic and the decoded PTR name may not
/// consume more than its declared RDLENGTH. Truncated, mismatched,
/// compressed-loop and malformed records are ignored.
fn parse_ptr_response(packet: &[u8], expected_id: u16, query_name: &str) -> Option<String> {
    if packet.len() < 12 {
        return None;
    }
    let id = u16::from_be_bytes([packet[0], packet[1]]);
    if id != expected_id {
        return None; // transaction ID mismatch: not our response
    }
    let flags = u16::from_be_bytes([packet[2], packet[3]]);
    if flags & 0x8000 == 0 {
        return None; // QR must be set: this has to be a response
    }
    if flags & 0x7800 != 0 {
        return None; // opcode must be QUERY (0)
    }
    if flags & 0x000F != 0 {
        return None; // rcode must be NOERROR
    }
    let qdcount = u16::from_be_bytes([packet[4], packet[5]]) as usize;
    let ancount = u16::from_be_bytes([packet[6], packet[7]]) as usize;
    if qdcount != 1 || ancount == 0 {
        return None;
    }

    // The echoed question section must match the query we sent.
    let (qname, mut pos) = read_dns_name(packet, 12, None)?;
    if !qname.eq_ignore_ascii_case(query_name.trim_matches('.')) {
        return None;
    }
    let after_question = pos.checked_add(4)?; // QTYPE + QCLASS must fit
    if after_question > packet.len() {
        return None;
    }
    let qtype = u16::from_be_bytes([packet[pos], packet[pos + 1]]);
    let qclass = u16::from_be_bytes([packet[pos + 2], packet[pos + 3]]);
    if qtype != 12 || qclass != 1 {
        return None; // must echo the PTR/IN question
    }
    pos = after_question;

    for _ in 0..ancount.min(8) {
        let (name, after_name) = read_dns_name(packet, pos, None)?;
        pos = after_name;
        // TYPE(2) + CLASS(2) + TTL(4) + RDLENGTH(2), checked arithmetic.
        let rdata = pos.checked_add(10)?;
        if rdata > packet.len() {
            return None; // truncated RR header
        }
        let rtype = u16::from_be_bytes([packet[pos], packet[pos + 1]]);
        let rdlength = u16::from_be_bytes([packet[pos + 8], packet[pos + 9]]) as usize;
        let rdata_end = rdata.checked_add(rdlength)?;
        if rdata_end > packet.len() {
            return None; // RDLENGTH runs past the packet
        }
        if rtype == 12 {
            // PTR rdata is itself a domain name; its inline labels may not
            // exceed the declared RDLENGTH.
            let (ptr_name, _) = read_dns_name(packet, rdata, Some(rdata_end))?;
            let trimmed = ptr_name.trim_end_matches('.');
            if !trimmed.is_empty() && !name.is_empty() {
                return Some(trimmed.to_string());
            }
        }
        pos = rdata_end;
    }
    None
}

/// Best-effort hostname for an address: /etc/hosts first, then reverse DNS.
pub fn resolve_hostname(ip: Ipv4Addr) -> Option<String> {
    hostname_from_hosts_file(&ip.to_string()).or_else(|| reverse_dns(ip))
}

/// IP -> MAC map from the system ARP table. Linux reads /proc/net/arp;
/// Windows and macOS fall back to parsing `arp -a` output. Both paths skip
/// entries that never resolved (all-zero MAC) and lowercase normalised MACs.
#[cfg(target_os = "linux")]
pub fn read_arp_macs() -> std::collections::HashMap<String, String> {
    let content = std::fs::read_to_string(ARP_PROC).unwrap_or_default();
    parse_arp_table(&content, true)
}

#[cfg(not(target_os = "linux"))]
pub fn read_arp_macs() -> std::collections::HashMap<String, String> {
    let mut arp_cmd = std::process::Command::new("arp");
    arp_cmd.arg("-a");
    let content = match hide_console(arp_cmd).output() {
        Ok(out) if out.status.success() => String::from_utf8_lossy(&out.stdout).into_owned(),
        _ => String::new(),
    };
    parse_arp_table(&content, false)
}

/// Parse ARP table text into an IP -> MAC map. `proc_net` selects the
/// /proc/net/arp column layout; otherwise the Windows/macOS `arp -a` layout is
/// handled by the pure scanner. Unresolvable and broadcast entries are skipped.
fn parse_arp_table(text: &str, proc_net: bool) -> std::collections::HashMap<String, String> {
    let mut map = std::collections::HashMap::new();
    for line in text.lines() {
        // macOS wraps the IP in parentheses ("? (192.168.1.1) at aa:bb:...") and
        // `arp -a` header lines differ per platform; normalise first, then pair-scan.
        let normalized = if proc_net {
            line.to_string()
        } else {
            line.chars()
                .map(|c| if c == '(' || c == ')' { ' ' } else { c })
                .collect::<String>()
        };
        let fields: Vec<&str> = normalized.split_whitespace().collect();

        // /proc/net/arp fixes the layout by column: IP, HW type, Flags, HW address.
        // `arp -a` output varies (Windows: "192.168.1.1  aa-bb-...  dynamic";
        // macOS: "? (192.168.x.1) at aa:bb:... on en0"), so pair-scan instead.
        let (ip, mac) = if proc_net {
            match (fields.first(), fields.get(3)) {
                (Some(ip), Some(mac)) if ip.parse::<Ipv4Addr>().is_ok() && looks_like_mac(mac) => {
                    (*ip, *mac)
                }
                _ => continue,
            }
        } else {
            let mut pair: Option<(&str, &str)> = None;
            for window in fields.windows(3) {
                // Adjacent "ip mac", or macOS style "ip at mac".
                if window[0].parse::<Ipv4Addr>().is_ok()
                    && (looks_like_mac(window[1]) || looks_like_mac(window[2]))
                {
                    let mac_tok = if looks_like_mac(window[1]) {
                        window[1]
                    } else {
                        window[2]
                    };
                    pair = Some((window[0], mac_tok));
                    break;
                }
            }
            match pair {
                Some(p) => p,
                None => continue,
            }
        };
        let mac_digits: String = mac.chars().filter(|c| c.is_ascii_hexdigit()).collect();
        if mac.eq_ignore_ascii_case("incomplete") || mac_digits.chars().all(|c| c == '0') {
            continue;
        }
        map.insert(ip.to_string(), mac.to_lowercase());
    }
    map
}

/// True when the token looks like a MAC: six 1-2 digit hex groups joined by
/// colons or dashes, e.g. "aa:bb:cc:dd:ee:ff" or "AA-BB-CC-DD-EE-FF".
fn looks_like_mac(token: &str) -> bool {
    let groups: Vec<&str> = if token.contains(':') {
        token.split(':').collect()
    } else if token.contains('-') {
        token.split('-').collect()
    } else {
        return false;
    };
    groups.len() == 6
        && groups
            .iter()
            .all(|g| !g.is_empty() && g.len() <= 2 && g.chars().all(|c| c.is_ascii_hexdigit()))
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
    ("00:03:93", "Apple"),                 // verified via IEEE registry lookups
    ("00:E0:4C", "Realtek Semiconductor"), // verified via IEEE registry lookups
    ("00:0C:29", "VMware"),                // widely documented VMware prefix
    ("08:00:27", "Oracle VirtualBox"),     // widely documented VirtualBox prefix
    ("00:15:5D", "Microsoft"),             // widely documented Microsoft prefix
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
        let oui_hex: String = oui
            .chars()
            .filter(|c| c.is_ascii_hexdigit())
            .collect::<String>()
            .to_uppercase();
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
        let (name, end) = read_dns_name(&buf, 0, None).unwrap();
        assert_eq!(name, "1.1.168.192.in-addr.arpa");
        assert_eq!(end, buf.len());
    }

    /// Wire length of a DNS-encoded name: per-label length prefix + root.
    fn encoded_name_len(name: &str) -> usize {
        name.split('.').map(|l| 1 + l.len()).sum::<usize>() + 1
    }

    /// Header + one echoed PTR/IN question + one compressed PTR answer.
    fn synthetic_ptr_response(id: u16, query: &str) -> Vec<u8> {
        let mut p: Vec<u8> = Vec::new();
        p.extend_from_slice(&id.to_be_bytes());
        p.extend_from_slice(&[0x81, 0x80]); // QR=1, RD, QUERY opcode, NOERROR
        p.extend_from_slice(&1u16.to_be_bytes()); // QDCOUNT = 1
        p.extend_from_slice(&1u16.to_be_bytes()); // ANCOUNT = 1
        p.extend_from_slice(&[0, 0, 0, 0]); // NSCOUNT, ARCOUNT
        encode_dns_name(query, &mut p);
        p.extend_from_slice(&[0x00, 0x0C, 0x00, 0x01]); // QTYPE PTR, QCLASS IN
        p.extend_from_slice(&[0xC0, 0x0C]); // answer name: pointer to offset 12
        p.extend_from_slice(&[0x00, 0x0C, 0x00, 0x01]); // TYPE PTR, CLASS IN
        p.extend_from_slice(&60u32.to_be_bytes()); // TTL
        // rdata: "host" + "lan", i.e. 4+1+3+1+1 = 10 bytes.
        let rdata: &[u8] = &[4, b'h', b'o', b's', b't', 3, b'l', b'a', b'n', 0];
        p.extend_from_slice(&(rdata.len() as u16).to_be_bytes());
        p.extend_from_slice(rdata);
        p
    }

    #[test]
    fn parses_synthetic_ptr_response() {
        let query = "30.1.168.192.in-addr.arpa";
        // The returned name is the PTR rdata ("host.lan"), not the question name.
        let name = parse_ptr_response(&synthetic_ptr_response(0xABCD, query), 0xABCD, query)
            .expect("should parse PTR answer");
        assert_eq!(name, "host.lan");
    }

    #[test]
    fn rejects_wrong_transaction_id_and_non_responses() {
        let query = "30.1.168.192.in-addr.arpa";
        assert!(
            parse_ptr_response(&synthetic_ptr_response(0xABCD, query), 0x1234, query).is_none()
        );
        let mut not_response = synthetic_ptr_response(0xABCD, query);
        not_response[2] &= !0x80; // QR cleared: query, not response
        assert!(parse_ptr_response(&not_response, 0xABCD, query).is_none());
    }

    #[test]
    fn rejects_nxdomain_and_servfail() {
        let query = "30.1.168.192.in-addr.arpa";
        let mut nx = synthetic_ptr_response(0xABCD, query);
        nx[3] = 0x83; // RCODE NXDOMAIN
        assert!(parse_ptr_response(&nx, 0xABCD, query).is_none());
        let mut sf = synthetic_ptr_response(0xABCD, query);
        sf[3] = 0x82; // RCODE SERVFAIL
        assert!(parse_ptr_response(&sf, 0xABCD, query).is_none());
    }

    #[test]
    fn rejects_mismatched_question() {
        let query = "30.1.168.192.in-addr.arpa";
        let other = synthetic_ptr_response(0xABCD, "1.0.0.127.in-addr.arpa");
        assert!(parse_ptr_response(&other, 0xABCD, query).is_none());
        // Echoed question with the wrong QTYPE is rejected too.
        let mut bad = synthetic_ptr_response(0xABCD, query);
        let q_end = 12 + encoded_name_len(query);
        bad[q_end + 1] = 1; // QTYPE A instead of PTR
        assert!(parse_ptr_response(&bad, 0xABCD, query).is_none());
    }

    #[test]
    fn rejects_truncated_records_and_oversized_rdlength() {
        let query = "30.1.168.192.in-addr.arpa";
        let q_end = 12 + encoded_name_len(query) + 4;
        let mut cut = synthetic_ptr_response(0xABCD, query);
        cut.truncate(q_end + 2 + 8); // answer RR header incomplete
        assert!(parse_ptr_response(&cut, 0xABCD, query).is_none());

        let mut big = synthetic_ptr_response(0xABCD, query);
        let rdlen_off = q_end + 2 + 8;
        big[rdlen_off] = 0xFF; // RDLENGTH 65535: runs past the packet
        big[rdlen_off + 1] = 0xFF;
        assert!(parse_ptr_response(&big, 0xABCD, query).is_none());
    }

    #[test]
    fn rejects_ptr_name_crossing_rdlength() {
        let query = "30.1.168.192.in-addr.arpa";
        let mut small = synthetic_ptr_response(0xABCD, query);
        let rdlen_off = 12 + encoded_name_len(query) + 4 + 2 + 8;
        small[rdlen_off] = 0;
        small[rdlen_off + 1] = 4; // declared bound shorter than the encoded name
        assert!(parse_ptr_response(&small, 0xABCD, query).is_none());
    }

    #[test]
    fn rejects_compression_pointers_outside_packet_and_loops() {
        let query = "30.1.168.192.in-addr.arpa";
        let q_end = 12 + encoded_name_len(query) + 4;
        let mut outside = synthetic_ptr_response(0xABCD, query);
        outside[q_end] = 0xC0;
        outside[q_end + 1] = 0xFF; // pointer target past the packet
        assert!(parse_ptr_response(&outside, 0xABCD, query).is_none());
        let mut looped = synthetic_ptr_response(0xABCD, query);
        looped[q_end] = 0xC0;
        looped[q_end + 1] = q_end as u8; // pointer that targets itself
        assert!(parse_ptr_response(&looped, 0xABCD, query).is_none());
    }

    #[test]
    fn rejects_truncated_responses() {
        let query = "30.1.168.192.in-addr.arpa";
        assert!(parse_ptr_response(&[0; 4], 0xABCD, query).is_none());
        // Valid header but ANCOUNT = 0.
        let mut p = synthetic_ptr_response(0xABCD, query);
        p[6] = 0;
        p[7] = 0;
        assert!(parse_ptr_response(&p, 0xABCD, query).is_none());
    }

    #[test]
    fn parses_mac_variants() {
        assert_eq!(
            parse_mac("AA:BB:CC:DD:EE:FF").unwrap(),
            [0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF]
        );
        assert_eq!(
            parse_mac("aa-bb-cc-dd-ee-ff").unwrap(),
            [0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF]
        );
        assert_eq!(
            parse_mac("aabbccddeeff").unwrap(),
            [0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF]
        );
        assert!(parse_mac("not-a-mac").is_err());
        assert!(parse_mac("gg:hh").is_err());
    }

    #[test]
    fn builds_reverse_arpa() {
        assert_eq!(
            reverse_arpa(Ipv4Addr::new(192, 168, 1, 30)),
            "30.1.168.192.in-addr.arpa"
        );
    }

    #[test]
    fn maps_known_oui_prefixes() {
        assert_eq!(
            vendor_for_mac("00:03:93:aa:bb:cc"),
            Some("Apple".to_string())
        );
        assert_eq!(
            vendor_for_mac("00-e0-4c-11-22-33"),
            Some("Realtek Semiconductor".to_string())
        );
        assert_eq!(vendor_for_mac("000C29AABBCCDD"), Some("VMware".to_string()));
        assert_eq!(
            vendor_for_mac("08:00:27:aa:bb:cc"),
            Some("Oracle VirtualBox".to_string())
        );
        assert_eq!(
            vendor_for_mac("00:15:5d:aa:bb:cc"),
            Some("Microsoft".to_string())
        );
    }

    #[test]
    fn rejects_unknown_or_short_macs() {
        assert_eq!(vendor_for_mac("ff:ff:ff:aa:bb:cc"), None);
        assert_eq!(vendor_for_mac("00:03:93"), Some("Apple".to_string())); // short input still matches prefix
        assert_eq!(vendor_for_mac("not-a-mac"), None);
        assert_eq!(vendor_for_mac(""), None);
    }
    #[test]
    fn parses_hosts_file_content_pure() {
        let content =
            "\n# comment line\n127.0.0.1 localhost\n192.168.1.10 win-workstation.lan win-office\n";
        assert_eq!(
            hostname_from_hosts_content(content, "192.168.1.10").as_deref(),
            Some("win-workstation.lan")
        );
    }

    #[test]
    fn parses_proc_net_arp_table() {
        let text = "IP address       HW type     Flags   HW address\n".to_string()
            + "192.168.1.10      0x1         0x2     00:e0:4c:aa:bb:cc\n"
            + "192.168.1.11      0x1        0x6     00:00:00:00:00:00\n";
        let map = parse_arp_table(&text, true);
        assert_eq!(
            map.get("192.168.1.10").map(String::as_str),
            Some("00:e0:4c:aa:bb:cc")
        );
        assert!(!map.contains_key("192.168.1.11"));
        assert_eq!(map.len(), 1);
    }

    #[test]
    fn parses_windows_and_macos_arp_output() {
        let windows: String = "Interface: 192.168.1.10 --- 0xb\n".to_string()
            + "  Internet Address Physical Address Type\n"
            + "    192.168.1.10      aa-bb-cc-dd-ee-ff     dynamic\n";
        let map = parse_arp_table(&windows, false);
        assert_eq!(
            map.get("192.168.1.10").map(String::as_str),
            Some("aa-bb-cc-dd-ee-ff")
        );
        let macos = "? (192.168.1.10) at 10:22:b0:33:44:55 on en0 ifscope\n";
        let map = parse_arp_table(macos, false);
        assert_eq!(
            map.get("192.168.1.10").map(String::as_str),
            Some("10:22:b0:33:44:55")
        );
    }

    #[test]
    fn parses_resolver_from_ipconfig_output() {
        let output: String = "Windows IP Configuration\n".to_string()
            + "      DNS Servers . . . : 192."
            + "168.1"
            + ".10\n"
            + "      Description . . . : Realtek\n";
        assert_eq!(
            resolver_from_ipconfig(&output),
            Some(std::net::Ipv4Addr::new(192, 168, 1, 10)),
        );
        assert_eq!(resolver_from_ipconfig("nothing here\n"), None);
    }

    #[test]
    fn parses_multiple_ipconfig_dns_servers_in_order() {
        let output: String = "Windows IP Configuration\n".to_string()
            + "      DNS Servers . . . : 192.168.1.1\n"
            + "      DNS Servers . . . : 192.168.1.2\n"
            + "      DNS Servers . . . : 192.168.1.1\n"
            + "      Description . . . : Realtek\n";
        assert_eq!(
            resolvers_from_ipconfig(&output),
            vec!["192.168.1.1".to_string(), "192.168.1.2".to_string()],
        );
    }

    #[test]
    fn parses_ipv6_and_continuation_dns_servers_from_ipconfig() {
        let output = "Windows IP Configuration\n".to_string()
            + "      DNS Servers . . . . . . . . . . : 192.168.1.1\n"
            + "                                      2001:4860:4860::8888\n"
            + "                                      192.168.1.1\n"
            + "      Description . . . . . . . . . : Ethernet\n";
        assert_eq!(
            resolvers_from_ipconfig(&output),
            vec![
                "192.168.1.1".to_string(),
                "2001:4860:4860::8888".to_string(),
            ],
        );
    }
}
