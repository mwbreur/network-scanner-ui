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
// Minimal, structure-aware DER parsing (no x509 crate).
// ---------------------------------------------------------------------------

/// Read one definite-length DER TLV and return (tag, value, remaining input).
/// Rejects indefinite, truncated, overlong and non-minimal length encodings.
fn read_tlv(input: &[u8]) -> Option<(u8, &[u8], &[u8])> {
    if input.len() < 2 {
        return None;
    }
    let tag = input[0];
    let first_len = input[1];
    let (length, header_len) = if first_len & 0x80 == 0 {
        (usize::from(first_len), 2usize)
    } else {
        let n = usize::from(first_len & 0x7f);
        if n == 0 || n > std::mem::size_of::<usize>() || input.len() < 2 + n || input[2] == 0 {
            return None;
        }
        let mut length = 0usize;
        for byte in &input[2..2 + n] {
            length = length.checked_mul(256)?.checked_add(usize::from(*byte))?;
        }
        if length < 128 {
            return None;
        }
        (length, 2 + n)
    };
    let end = header_len.checked_add(length)?;
    if end > input.len() {
        return None;
    }
    Some((tag, &input[header_len..end], &input[end..]))
}

/// Locate the exact validity and subject fields in an X.509 Certificate.
/// Certificate ::= SEQUENCE { tbsCertificate, signatureAlgorithm, signatureValue }
/// TBSCertificate ::= SEQUENCE { version?, serial, signature, issuer, validity, subject, ... }
fn certificate_fields(der: &[u8]) -> Option<(&[u8], &[u8])> {
    let (tag, certificate, tail) = read_tlv(der)?;
    if tag != 0x30 || !tail.is_empty() {
        return None;
    }
    let (tag, tbs, _) = read_tlv(certificate)?;
    if tag != 0x30 {
        return None;
    }

    let mut fields = tbs;
    if fields.first() == Some(&0xa0) {
        fields = read_tlv(fields)?.2; // optional explicit version
    }
    let (tag, _, rest) = read_tlv(fields)?;
    if tag != 0x02 {
        return None;
    }
    let (tag, _, rest) = read_tlv(rest)?;
    if tag != 0x30 {
        return None;
    }
    let (tag, _, rest) = read_tlv(rest)?; // issuer
    if tag != 0x30 {
        return None;
    }
    let (tag, validity, rest) = read_tlv(rest)?;
    if tag != 0x30 {
        return None;
    }
    let (tag, subject, _) = read_tlv(rest)?;
    if tag != 0x30 {
        return None;
    }
    Some((validity, subject))
}

/// Parse the two Time values from the actual TBSCertificate validity sequence.
fn parse_validity(der: &[u8]) -> Option<(i64, i64)> {
    let (validity, _) = certificate_fields(der)?;
    let (tag1, before, rest) = read_tlv(validity)?;
    let (tag2, after, tail) = read_tlv(rest)?;
    if !matches!(tag1, 0x17 | 0x18)
        || !matches!(tag2, 0x17 | 0x18)
        || !tail.is_empty()
    {
        return None;
    }
    let not_before = parse_time(before)?;
    let not_after = parse_time(after)?;
    if not_before >= not_after {
        return None;
    }
    Some((not_before, not_after))
}

/// Parse RFC 5280 UTCTime (YYMMDDHHMMSSZ) or GeneralizedTime (YYYYMMDDHHMMSSZ).
fn parse_time(raw: &[u8]) -> Option<i64> {
    let text = std::str::from_utf8(raw).ok()?;
    if !text.ends_with('Z') {
        return None;
    }
    let digits = &text[..text.len().checked_sub(1)?];
    if !digits.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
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
    let hour: i64 = rest.get(4..6)?.parse().ok()?;
    let minute: i64 = rest.get(6..8)?.parse().ok()?;
    let second: i64 = rest.get(8..10)?.parse().ok()?;
    if !(1..=12).contains(&month) || !(0..=23).contains(&hour)
        || !(0..=59).contains(&minute) || !(0..=59).contains(&second)
    {
        return None;
    }
    let leap = year % 4 == 0 && (year % 100 != 0 || year % 400 == 0);
    let days_in_month = match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 if leap => 29,
        2 => 28,
        _ => return None,
    };
    if !(1..=days_in_month).contains(&day) {
        return None;
    }

    // Days-from-civil algorithm (Howard Hinnant).
    let y = if month <= 2 { year - 1 } else { year };
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = y - era * 400;
    let mp = (month + 9) % 12;
    let doy = (153 * mp + 2) / 5 + day - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    let days = era * 146097 + doe - 719468;
    Some(days * 86400 + hour * 3600 + minute * 60 + second)
}

/// Extract the subject CN from the subject Name only (not the issuer Name).
fn render_subject(der: &[u8]) -> String {
    let Some((_, subject)) = certificate_fields(der) else {
        return "(unnamed)".to_string();
    };
    const OID_CN: &[u8] = &[0x55, 0x04, 0x03];
    let mut rdns = subject;
    while !rdns.is_empty() {
        let Some((tag, set, rest)) = read_tlv(rdns) else { break };
        if tag != 0x31 {
            break;
        }
        let mut attributes = set;
        while !attributes.is_empty() {
            let Some((tag, attribute, next_attribute)) = read_tlv(attributes) else { break };
            if tag != 0x30 {
                break;
            }
            if let Some((oid_tag, oid, value_tlv)) = read_tlv(attribute) {
                if oid_tag == 0x06 && oid == OID_CN {
                    if let Some((value_tag, value, _)) = read_tlv(value_tlv) {
                        let text = match value_tag {
                            0x0c | 0x13 | 0x16 => String::from_utf8_lossy(value).into_owned(),
                            0x1e if value.len() % 2 == 0 => {
                                let units = value.chunks_exact(2)
                                    .map(|pair| u16::from_be_bytes([pair[0], pair[1]]));
                                String::from_utf16_lossy(&units.collect::<Vec<_>>())
                            }
                            _ => String::new(),
                        };
                        if !text.is_empty() && text.chars().all(|c| c.is_ascii_graphic() || c == ' ') {
                            return format!("CN={text}");
                        }
                    }
                }
            }
            attributes = next_attribute;
        }
        rdns = rest;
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
            rustls::SignatureScheme::RSA_PSS_SHA256,
            rustls::SignatureScheme::RSA_PSS_SHA384,
            rustls::SignatureScheme::RSA_PSS_SHA512,
            rustls::SignatureScheme::ECDSA_NISTP256_SHA256,
            rustls::SignatureScheme::ECDSA_NISTP384_SHA384,
            rustls::SignatureScheme::ECDSA_NISTP521_SHA512,
            rustls::SignatureScheme::ED25519,
            rustls::SignatureScheme::RSA_PKCS1_SHA256,
            rustls::SignatureScheme::RSA_PKCS1_SHA384,
            rustls::SignatureScheme::RSA_PKCS1_SHA512,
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
