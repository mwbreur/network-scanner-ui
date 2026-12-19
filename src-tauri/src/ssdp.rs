//! Read-only SSDP / UPnP device discovery (issue #46).
//!
//! Same shape as [`crate::mdns`]: a pure, unit-tested parser core plus a
//! time-bounded best-effort listener. We send one `M-SEARCH * HTTP/1.1` for
//! `ssdp:all` and collect whatever the LAN answers — responses arrive unicast
//! to our source port, while neighbouring devices' own `M-SEARCH` broadcasts
//! are useful presence signals too (read-only: we never answer).
//!
//! Reference: UPnP Device Architecture v1.1 §1.1.2 / §1.3; multicast group
//! 239.255.255.250, port 1900.

use std::io;
use std::net::{Ipv4Addr, SocketAddr, UdpSocket};
use std::time::{Duration, Instant};

pub const SSDP_GROUP_V4: Ipv4Addr = Ipv4Addr::new(239, 255, 255, 250);
pub const SSDP_PORT: u16 = 1900;

const MAX_DATAGRAM: usize = 8192;

/// Safety valve so a chatty LAN cannot grow the result without bound.
pub const MAX_MESSAGES: usize = 256;

/// Per-recv read timeout; the listen loop re-checks the deadline each round.
const RECV_SLICE: Duration = Duration::from_millis(250);

#[derive(Clone, Debug, PartialEq)]
pub struct SsdpMessage {
    /// First line verbatim: `HTTP/1.1 200 OK` or `M-SEARCH * HTTP/1.1`.
    pub status_line: String,
    /// Header pairs in wire order; lookup is case-insensitive via [`Self::header`].
    pub headers: Vec<(String, String)>,
}

impl SsdpMessage {
    /// Case-insensitive header lookup (HTTP header names are case-insensitive).
    pub fn header(&self, name: &str) -> Option<&str> {
        let needle = name.to_ascii_lowercase();
        self.headers
            .iter()
            .find(|(k, _)| k.to_ascii_lowercase() == needle)
            .map(|(_, v)| v.as_str())
    }

    /// True when the datagram is a `M-SEARCH` request (sent by *other* devices
    /// or echoed probes) rather than an HTTP-style response.
    pub fn is_search_request(&self) -> bool {
        self.status_line
            .to_ascii_uppercase()
            .starts_with("M-SEARCH")
    }
}

/// Parse one SSDP datagram. Tolerates `\n`-only line endings and stops at the
/// first empty line (the XML body after it is irrelevant for discovery).
/// Garbage without an `HTTP/` token in the first line — or with no headers —
/// returns `None`; nothing here trusts the wire.
pub fn parse_ssdp(datagram: &[u8]) -> Option<SsdpMessage> {
    let text = String::from_utf8_lossy(datagram);
    let mut lines = text.lines();
    let first = lines.next()?.trim_end();
    if first.is_empty() || !first.contains("HTTP/") {
        return None;
    }

    let mut headers: Vec<(String, String)> = Vec::new();
    for line in lines {
        let line = line.trim_end();
        if line.is_empty() {
            break; // start of the body (or end of headers)
        }
        if line.starts_with(' ') || line.starts_with('\t') {
            continue; // folded continuation line — rare in SSDP, skip safely
        }
        if let Some((name, value)) = line.split_once(':') {
            let name = name.trim();
            let value = value.trim();
            if !name.is_empty() {
                headers.push((name.to_string(), value.to_string()));
            }
        }
    }

    if headers.is_empty() {
        return None; // no signal worth keeping
    }
    Some(SsdpMessage {
        status_line: first.to_string(),
        headers,
    })
}

/// Build the standard `M-SEARCH` probe for `ssdp:all`. Responses come back to
/// our source port; `mx_seconds` is how long neighbours may wait before replying.
pub fn build_mssearch(mx_seconds: u16) -> Vec<u8> {
    let mut msg = String::with_capacity(160);
    msg.push_str("M-SEARCH * HTTP/1.1\r\n");
    msg.push_str(&format!("HOST: {}.{}\r\n", SSDP_GROUP_V4, SSDP_PORT));
    msg.push_str("MAN: \"ssdp\"\r\n");
    msg.push_str("ST: ssdp:all\r\n");
    msg.push_str(&format!("MX: {}\r\n", mx_seconds));
    msg.push_str("USER-AGENT: network-scanner-ui/0.1 SSDP\r\n");
    msg.push_str("\r\n");
    msg.into_bytes()
}

/// Time-bounded best-effort SSDP listen: send one `M-SEARCH`, then collect
/// parsed messages (with their source addresses) until the deadline. Bind or
/// send failures end the listen early; discovery is opt-in and never fails
/// the caller. Returns at most [`MAX_MESSAGES`].
pub fn listen_ssdp(listen_for: Duration) -> Vec<(SocketAddr, SsdpMessage)> {
    let socket = match UdpSocket::bind("0.0.0.0:0") {
        Ok(socket) => socket,
        Err(_) => return Vec::new(),
    };
    // Linux requires SO_BROADCAST to send to a multicast group from here.
    let _ = socket.set_broadcast(true);
    let _ = socket.join_multicast_v4(&SSDP_GROUP_V4, &Ipv4Addr::UNSPECIFIED);
    if socket.set_read_timeout(Some(RECV_SLICE)).is_err() {
        return Vec::new();
    }

    // MX jitter so consecutive scans don't synchronise with each other.
    let mx = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| (d.subsec_nanos() % 3 + 1) as u16)
        .unwrap_or(2);
    let _ = socket.send_to(&build_mssearch(mx), (SSDP_GROUP_V4, SSDP_PORT));

    let deadline = Instant::now() + listen_for;
    let mut messages: Vec<(SocketAddr, SsdpMessage)> = Vec::new();
    let mut buf = [0u8; MAX_DATAGRAM];

    while Instant::now() < deadline && messages.len() < MAX_MESSAGES {
        match socket.recv_from(&mut buf) {
            Ok((len, sender)) => {
                if let Some(parsed) = parse_ssdp(&buf[..len]) {
                    messages.push((sender, parsed));
                }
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

    messages.truncate(MAX_MESSAGES);
    messages
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_response() -> Vec<u8> {
        concat!(
            "HTTP/1.1 200 OK\r\n",
            "CACHE-CONTROL: max-age=1800\r\n",
            "ST: urn:schemas-upnp-org:device:MediaServer:1\r\n",
            "USN: uuid:1234-abcd::urn:schemas-upnp-org:device:MediaServer:1\r\n",
            "LOCATION: http://192.168.1.24:8200/description.xml\r\n",
            "SERVER: Linux/4.9 UPnP/1.0 MyServer/1.0\r\n",
            "\r\n",
            "<rootDevice>…</rootDevice>\r\n"
        )
        .as_bytes()
        .to_vec()
    }

    #[test]
    fn parses_response_headers_and_lookup() {
        let msg = parse_ssdp(&sample_response()).expect("valid response");
        assert_eq!(msg.status_line, "HTTP/1.1 200 OK");
        assert!(!msg.is_search_request());
        assert_eq!(
            msg.header("usn"),
            Some("uuid:1234-abcd::urn:schemas-upnp-org:device:MediaServer:1")
        );
        assert_eq!(
            msg.header("LOCATION"),
            Some("http://192.168.1.24:8200/description.xml")
        );
        assert_eq!(
            msg.header("server"),
            Some("Linux/4.9 UPnP/1.0 MyServer/1.0")
        ); // case-insensitive
        assert_eq!(msg.header("nonexistent"), None);
    }

    #[test]
    fn parses_msearch_request_from_neighbour() {
        let datagram = concat!(
            "M-SEARCH * HTTP/1.1\r\n",
            "HOST: 239.255.255.250:1900\r\n",
            "MAN: \"ssdp\"\r\n",
            "ST: ssdp:all\r\n",
            "\r\n"
        );
        let msg = parse_ssdp(datagram.as_bytes()).expect("valid request");
        assert!(msg.is_search_request());
        assert_eq!(msg.header("st"), Some("ssdp:all"));
    }

    #[test]
    fn tolerates_lf_only_line_endings_and_stops_at_body() {
        let datagram =
            "HTTP/1.1 200 OK\nSERVER: Test/1.0\nLOCATION: http://x/y\n\nbody junk\r\nmore";
        let msg = parse_ssdp(datagram.as_bytes()).expect("valid response");
        assert_eq!(msg.header("server"), Some("Test/1.0"));
        // Anything after the blank line must not leak into headers.
        assert_eq!(msg.headers.len(), 2);
    }

    #[test]
    fn rejects_garbage_and_headerless_messages() {
        assert_eq!(parse_ssdp(b""), None);
        assert_eq!(parse_ssdp(b"\r\n\r\n"), None);
        assert_eq!(parse_ssdp(b"not http at all\r\nX-Header: 1\r\n"), None);
        assert_eq!(parse_ssdp(b"HTTP/1.1 200 OK\r\n\r\n"), None); // no headers → no signal
    }

    #[test]
    fn skips_folded_continuation_lines() {
        let datagram = "HTTP/1.1 200 OK\r\nSERVER: Split\r\n over lines\r\nUSN: uuid:9\r\n\r\n";
        let msg = parse_ssdp(datagram.as_bytes()).expect("valid response");
        assert_eq!(msg.header("server"), Some("Split"));
        assert_eq!(msg.header("usn"), Some("uuid:9"));
    }

    #[test]
    fn mssearch_probe_is_well_formed() {
        let probe = String::from_utf8(build_mssearch(2)).expect("ascii");
        assert!(probe.starts_with("M-SEARCH * HTTP/1.1\r\n"));
        assert!(probe.contains("ST: ssdp:all\r\n"));
        assert!(probe.ends_with("\r\n\r\n")); // blank line terminates the message
    }
}
