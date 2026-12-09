// TLS certificate inspection for port 443-style listeners.
// Performs a real handshake with SNI set to the target IP (no verification —
// we want the cert even if it's self-signed/expired) and reports subject,
// validity window and days remaining.

use std::time::{SystemTime, UNIX_EPOCH};
use tokio::net::TcpStream;
use tokio_rustls::TlsConnector;

#[derive(serde::Serialize, serde::Deserialize, Clone, Debug, PartialEq)]
pub struct TlsInfo {
    pub subject: String,
    pub not_before: i64, // unix seconds
    pub not_after: i64,  // unix seconds
    pub days_remaining: i64,
}

fn unix_now() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

/// Connect to `ip:port`, complete a TLS handshake with SNI = the dotted IP text,
/// and summarise the peer certificate. None on any failure (refused/timeout/no TLS).
pub async fn inspect_cert(ip: std::net::Ipv4Addr, port: u16) -> Option<TlsInfo> {
    use rustls_pki_types::ServerName;

    let addr = std::net::SocketAddr::new(std::net::IpAddr::V4(ip), port);
    let stream = tokio::time::timeout(
        std::time::Duration::from_millis(1500),
        TcpStream::connect(addr),
    )
    .await
    .ok()?
    .ok()?;

    // IP literals are not valid SNI names; use the DNS variant of the dotted text
    // so servers that route on SNI still answer.
    let server_name = ServerName::try_from(ip.to_string()).ok()?;
    let config = rustls::ClientConfig::builder()
        .dangerous()
        .with_custom_certificate_verifier(std::sync::Arc::new(AcceptAny))
        .with_no_client_auth();
    let connector = TlsConnector::from(std::sync::Arc::new(config));

    let tls_stream = tokio::time::timeout(
        std::time::Duration::from_millis(2500),
        connector.connect(server_name, stream),
    )
    .await
    .ok()?
    .ok()?;

    let (_, conn) = tls_stream.get_ref();
    let certs: Vec<rustls::pki_types::CertificateDer<'static>> =
        conn.peer_certificates().map(<[rustls::pki_types::CertificateDer<'static>]>::to_vec).unwrap_or_default();
    let leaf = certs.first()?;

    let (not_before, not_after) = parse_validity(leaf.as_ref())?;
    let now = unix_now();
    Some(TlsInfo {
        subject: render_subject(leaf.as_ref()),
        not_before,
        not_after,
        days_remaining: (not_after - now) / 86400,
    })
}

// ---------------------------------------------------------------------------
// Minimal DER parsing (no x509 crate): find the validity Time pair inside a cert.
// ---------------------------------------------------------------------------

/// Skip one TLV header; returns the slice positioned at the value content.
fn skip_tlv_header(input: &[u8]) -> Option<&[u8]> {
    if input.is_empty() {
        return None;
    }
    match input.get(1)? {
        0x80 => None, // indefinite length — not expected in certs
        &len_byte if len_byte < 0x80 => Some(&input[2..]),
        _ => {
            let n = (input[1] & 0x7F) as usize;
            if input.len() < 2 + n {
                return None;
            }
            Some(&input[2 + n..])
        }
    }
}

/// Walk into: SEQUENCE(cert) -> SEQUENCE(tbsCertificate), then scan the tbs
/// content for the first two consecutive Time fields (UTCTime 0x17 /
/// GeneralizedTime 0x18). Robust enough for real certs; None rather than garbage.
fn parse_validity(der: &[u8]) -> Option<(i64, i64)> {
    let cert_body = skip_tlv_header(der)?; // into outer SEQUENCE value
    let tbs_body = skip_tlv_header(cert_body)?; // into tbsCertificate SEQUENCE value

    let bytes = tbs_body;
    let mut i = 0usize;
    while i + 2 < bytes.len() {
        if !matches!(bytes[i], 0x17 | 0x18) {
            i += 1;
            continue;
        }
        let len = bytes[i + 1] as usize;
        if len < 13 || i + 2 + len > bytes.len() {
            i += 1;
            continue;
        }
        let j = i + 2 + len;
        if j + 2 >= bytes.len() || !matches!(bytes[j], 0x17 | 0x18) {
            i += 1;
            continue;
        }
        let len2 = bytes[j + 1] as usize;
        if len2 < 13 || j + 2 + len2 > bytes.len() {
            i += 1;
            continue;
        }
        let t1 = &bytes[i + 2..j];
        let t2 = &bytes[j + 2..j + 2 + len2];
        if let (Some(a), Some(b)) = (parse_time(t1), parse_time(t2)) {
            // notBefore < notAfter always; swap defensively.
            return Some(if a < b { (a, b) } else { (b, a) });
        }
        i += 1;
    }
    None
}

/// Parse "YYMMDDHHMMSSZ" (UTCTime) or "YYYYMMDDHHMMSSZ" (GeneralizedTime).
fn parse_time(raw: &[u8]) -> Option<i64> {
    let text = std::str::from_utf8(raw).ok()?;
    let digits: String = text.trim_end_matches('Z').chars().filter(char::is_ascii_digit).collect();
    let (year, rest) = if digits.len() == 12 {
        let y: i64 = digits[..2].parse().ok()?;
        (if y >= 50 { 1900 + y } else { 2000 + y }, &digits[2..])
    } else if digits.len() == 14 {
        (digits[..4].parse::<i64>().ok()?, &digits[4..])
    } else {
        return None;
    };
    let month: i64 = rest.get(..2)?.parse().ok()?;
    let day: i64 = rest.get(2..4)?.parse().ok()?;
    if !(1..=12).contains(&month) || !(1..=31).contains(&day) {
        return None;
    }
    let hour: i64 = rest.get(4..6).and_then(|s| s.parse().ok()).unwrap_or(0);
    let min: i64 = rest.get(6..8).and_then(|s| s.parse().ok()).unwrap_or(0);
    let sec: i64 = rest.get(8..10).and_then(|s| s.parse().ok()).unwrap_or(0);

    // Days-from-civil algorithm (Howard Hinnant). The year is adjusted back by
    // one for January/February so the era arithmetic lines up with March–December.
    let y = if month <= 2 { year - 1 } else { year };
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = y - era * 400;
    let mp = (month + 9) % 12;
    let doy = (mp * 306 + 5) / 10 + day - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    let days = era * 146097 + doe - 719468;
    Some(days * 86400 + hour * 3600 + min * 60 + sec)
}

/// Best-effort subject CN from DER: find the first PrintableString/Set-Sequence
/// structure containing a dotted or single-label name. Falls back to "(unnamed)".
fn render_subject(der: &[u8]) -> String {
    // X.501 Name attributes appear as SEQUENCE { OID, SET { value } }. CN is OID
    // 2.5.4.3 (bytes 55 04 03). Scan for that OID and take the following string.
    let oid_cn = [0x06, 0x03, 0x55, 0x04, 0x03];
    for i in 0..der.len().saturating_sub(oid_cn.len() + 8) {
        if der[i..].starts_with(&oid_cn) {
            // After the OID: typically 0x0C (PrintableString) or 0x13/0x0C inside SET.
            let mut j = i + oid_cn.len();
            // skip optional SET wrapper bytes until a string tag
            while j < der.len() && !matches!(der[j], 0x0C | 0x13 | 0x1E) {
                j += 1;
                if j - i > 20 { break; }
            }
            if j < der.len() {
                let Some(&len) = der.get(j + 1) else { continue };
                let len = len as usize;
                if let Some(text) = der.get(j + 2..j + 2 + len).map(|b| String::from_utf8_lossy(b).into_owned()) {
                    if !text.is_empty() && text.chars().all(|c| c.is_ascii_graphic() || c == ' ') {
                        return format!("CN={text}");
                    }
                }
            }
        }
    }
    "(unnamed)".to_string()
}

/// Accepts any certificate — we are inspecting, not authenticating.
#[derive(Debug)]
struct AcceptAny;

impl rustls::client::danger::ServerCertVerifier for AcceptAny {
    fn verify_server_cert(
        &self,
        _end_entity: &rustls::pki_types::CertificateDer<'_>,
        _intermediates: &[rustls::pki_types::CertificateDer<'_>],
        _server_name: &rustls::pki_types::ServerName<'_>,
        _ocsp_response: &[u8],
        _now: rustls::pki_types::UnixTime,
    ) -> Result<rustls::client::danger::ServerCertVerified, rustls::Error> {
        Ok(rustls::client::danger::ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _cert: &rustls::pki_types::CertificateDer<'_>,
        _dss: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        Ok(rustls::client::danger::HandshakeSignatureValid::assertion())
    }

    fn verify_tls13_signature(
        &self,
        _message: &[u8],
        _cert: &rustls::pki_types::CertificateDer<'_>,
        _dss: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        Ok(rustls::client::danger::HandshakeSignatureValid::assertion())
    }

    fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
        vec![
            rustls::SignatureScheme::RSA_PKCS1_SHA256,
            rustls::SignatureScheme::ECDSA_NISTP256_SHA256,
            rustls::SignatureScheme::ED25519,
        ]
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_utctime_and_generalized() {
        // Known anchors: 1970-01-01T00:00Z == 0, 2026-01-01T00:00Z == 1767225600.
        assert_eq!(parse_time(b"700101000000Z").unwrap(), 0);
        let t = parse_time(b"261209000000Z").unwrap(); // UTCTime 2026-12-09
        assert_eq!(t, 1_796_774_400); // 2026-12-09T00:00Z (ground truth)
        assert!(t > 1_760_000_000); // after Jan 2026
        let g = parse_time(b"20261209000000Z").unwrap(); // GeneralizedTime
        assert_eq!(t, g);
        assert!(parse_time(b"garbage").is_none());
        assert!(parse_time(b"261399000000Z").is_none()); // month 13 rejected
    }

    #[test]
    fn finds_validity_in_synthetic_cert() {
        let t1 = [0x17u8, 13];
        let mut tbs_content: Vec<u8> = vec![0x02, 0x01, 0x02]; // INTEGER 2 (serial-ish filler)
        tbs_content.extend_from_slice(&t1);
        tbs_content.extend_from_slice(b"260101000000Z");
        tbs_content.extend_from_slice(&t1);
        tbs_content.extend_from_slice(b"311231235959Z");
        // DER length encoding: >= 128 bytes uses long form (0x81 + one byte).
        fn der_len(content_len: usize) -> Vec<u8> {
            if content_len < 128 {
                vec![content_len as u8]
            } else {
                vec![0x81, content_len as u8]
            }
        }
        let mut tbs = vec![0x30];
        tbs.extend_from_slice(&der_len(tbs_content.len()));
        tbs.extend_from_slice(&tbs_content);
        let mut der = vec![0x30];
        der.extend_from_slice(&der_len(tbs.len()));
        der.extend_from_slice(&tbs);

        println!("DER: {:02x?}", der);
        let (a, b) = parse_validity(&der).expect("should find validity");
        println!("parsed a={} b={}", a, b);
        assert!(a < b);
        // 2026-01-01 and 2031-12-31 sanity bounds
        // 2026-01-01T00:00Z = 1767225600; upper bound mid-2026.
        assert!(a > 1_767_000_000 && a < 1_783_000_000);
    }

    #[test]
    fn rejects_garbage() {
        assert!(parse_validity(&[0x30, 0x00]).is_none());
        assert!(parse_validity(b"not a cert").is_none());
    }
}
