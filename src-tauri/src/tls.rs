// TLS certificate inspection for port 443-style listeners.
// Performs a real handshake WITHOUT an SNI extension for IP-literal targets
// (RFC 6066 §3 forbids SNI names that are IP addresses) with no certificate
// verification — we want the cert even if it's self-signed/expired — and
// reports subject, validity window and conservatively rounded days remaining.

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
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

/// Days until expiry with conservative rounding (issue #84): future offsets
/// round UP so a cert dying mid-day alerts a day early instead of late;
/// already-expired timestamps truncate toward zero. Pure math, unit-tested.
fn days_remaining(not_after: i64, now: i64) -> i64 {
    let diff = not_after.saturating_sub(now);
    if diff >= 0 {
        let q = diff / 86_400;
        if diff % 86_400 != 0 { q + 1 } else { q }
    } else {
        diff / 86_400
    }
}

/// Connect to `ip:port`, complete a TLS handshake with SNI = the dotted IP text,
/// without an SNI extension (IP literals must not carry SNI per RFC 6066 §3),
/// and summarises the peer certificate. None on any failure (refused/timeout/no TLS).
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

    // IP literals must NOT carry SNI (RFC 6066 §3): the IpAddress variant makes
    // rustls omit the extension entirely instead of sending a bogus DNS name.
    let server_name = ServerName::from(std::net::IpAddr::V4(ip));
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
    let certs: Vec<rustls::pki_types::CertificateDer<'static>> = conn
        .peer_certificates()
        .map(<[rustls::pki_types::CertificateDer<'static>]>::to_vec)
        .unwrap_or_default();
    let leaf = certs.first()?;

    let (not_before, not_after) = parse_validity(leaf.as_ref())?;
    let now = unix_now();
    Some(TlsInfo {
        subject: render_subject(leaf.as_ref()),
        not_before,
        not_after,
        days_remaining: days_remaining(not_after, now),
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
    if !matches!(tag1, 0x17 | 0x18) || !matches!(tag2, 0x17 | 0x18) || !tail.is_empty() {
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
    if !(1..=12).contains(&month)
        || !(0..=23).contains(&hour)
        || !(0..=59).contains(&minute)
        || !(0..=59).contains(&second)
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
        let Some((tag, set, rest)) = read_tlv(rdns) else {
            break;
        };
        if tag != 0x31 {
            break;
        }
        let mut attributes = set;
        while !attributes.is_empty() {
            let Some((tag, attribute, next_attribute)) = read_tlv(attributes) else {
                break;
            };
            if tag != 0x30 {
                break;
            }
            if let Some((oid_tag, oid, value_tlv)) = read_tlv(attribute)
                && oid_tag == 0x06
                && oid == OID_CN
                && let Some((value_tag, value, _)) = read_tlv(value_tlv)
            {
                let text = match value_tag {
                    0x0c | 0x13 | 0x16 => String::from_utf8_lossy(value).into_owned(),
                    0x1e if value.len() % 2 == 0 => {
                        let units = value
                            .as_chunks::<2>()
                            .0
                            .iter()
                            .map(|pair| u16::from_be_bytes([pair[0], pair[1]]));
                        String::from_utf16_lossy(&units.collect::<Vec<_>>())
                    }
                    _ => String::new(),
                };
                if !text.is_empty() && text.chars().all(|c| c.is_ascii_graphic() || c == ' ') {
                    return format!("CN={text}");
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
    use rustls::client::danger::ServerCertVerifier;

    fn der_tlv(tag: u8, value: &[u8]) -> Vec<u8> {
        let mut out = vec![tag];
        if value.len() < 128 {
            out.push(value.len() as u8);
        } else {
            let bytes = value.len().to_be_bytes();
            let first = bytes.iter().position(|b| *b != 0).unwrap();
            let encoded = &bytes[first..];
            out.push(0x80 | encoded.len() as u8);
            out.extend_from_slice(encoded);
        }
        out.extend_from_slice(value);
        out
    }

    fn der_sequence(value: &[u8]) -> Vec<u8> {
        der_tlv(0x30, value)
    }

    fn der_name(cn: &str) -> Vec<u8> {
        let mut attribute = der_tlv(0x06, &[0x55, 0x04, 0x03]);
        attribute.extend_from_slice(&der_tlv(0x0c, cn.as_bytes()));
        let attribute = der_tlv(0x30, &attribute);
        let set = der_tlv(0x31, &attribute);
        der_sequence(&set)
    }

    fn synthetic_cert(issuer_cn: &str, subject_cn: &str) -> Vec<u8> {
        let serial = der_tlv(0x02, &[1]);
        let signature = der_sequence(&[]);
        let issuer = der_name(issuer_cn);
        let mut validity = der_tlv(0x17, b"260101000000Z");
        validity.extend_from_slice(&der_tlv(0x17, b"311231235959Z"));
        let validity = der_sequence(&validity);
        let subject = der_name(subject_cn);
        let subject_public_key_info = der_sequence(&[]);
        let mut tbs = serial;
        tbs.extend_from_slice(&signature);
        tbs.extend_from_slice(&issuer);
        tbs.extend_from_slice(&validity);
        tbs.extend_from_slice(&subject);
        tbs.extend_from_slice(&subject_public_key_info);
        let tbs = der_sequence(&tbs);
        let mut certificate = tbs;
        certificate.extend_from_slice(&der_sequence(&[]));
        certificate.extend_from_slice(&der_tlv(0x03, &[0]));
        der_sequence(&certificate)
    }

    #[test]
    fn parses_utctime_and_generalized() {
        assert_eq!(parse_time(b"700101000000Z").unwrap(), 0);
        let t = parse_time(b"261209000000Z").unwrap();
        assert_eq!(t, 1_796_774_400);
        assert_eq!(t, parse_time(b"20261209000000Z").unwrap());
        assert!(parse_time(b"garbage").is_none());
        assert!(parse_time(b"261399000000Z").is_none());
        assert!(parse_time(b"260230000000Z").is_none()); // February 30
        assert!(parse_time(b"261231240000Z").is_none()); // hour 24
        assert!(parse_time(b"261231235960Z").is_none()); // second 60
        assert!(parse_time(b"261231235959+0000").is_none()); // RFC 5280 requires Z
    }

    #[test]
    fn reads_validity_and_subject_from_their_x509_fields() {
        let der = synthetic_cert("Issuer CA", "example.test");
        let (not_before, not_after) = parse_validity(&der).expect("should find X.509 validity");
        assert!(not_before < not_after);
        assert!(not_before > 1_767_000_000 && not_before < 1_783_000_000);
        // The issuer CN appears earlier in the certificate; the UI must show the subject CN.
        assert_eq!(render_subject(&der), "CN=example.test");
    }

    #[test]
    fn rejects_invalid_or_malformed_certificate_structure() {
        assert!(parse_validity(&[0x30, 0x00]).is_none());
        assert!(parse_validity(b"not a cert").is_none());
        assert_eq!(render_subject(b"not a cert"), "(unnamed)");
    }

    #[test]
    fn advertises_common_server_signature_schemes() {
        let schemes = AcceptAny.supported_verify_schemes();
        assert!(schemes.contains(&rustls::SignatureScheme::RSA_PSS_SHA256));
        assert!(schemes.contains(&rustls::SignatureScheme::ECDSA_NISTP384_SHA384));
        assert!(schemes.contains(&rustls::SignatureScheme::RSA_PKCS1_SHA256));
    }

    #[test]
    fn rejects_garbage() {
        assert!(parse_validity(&[0x30, 0x00]).is_none());
        assert!(parse_validity(b"not a cert").is_none());
    }

    #[test]
    fn days_remaining_rounds_up_for_future_expiry() {
        assert_eq!(days_remaining(86_400, 0), 1); // exact multiple stays exact
        assert_eq!(days_remaining(43_200, 0), 1); // half a day reads as a full day
        assert_eq!(days_remaining(86_401, 0), 2);
        assert_eq!(days_remaining(0, 0), 0);
    }

    #[test]
    fn days_remaining_truncates_toward_zero_when_expired() {
        assert_eq!(days_remaining(-1, 0), 0); // just expired: still 0
        assert_eq!(days_remaining(-86_399, 0), 0);
        assert_eq!(days_remaining(-86_400, 0), -1);
    }

    #[test]
    fn days_remaining_never_overflows_on_extremes() {
        // Saturating difference: extreme inputs clamp instead of wrapping.
        assert_eq!(days_remaining(i64::MAX, i64::MIN), i64::MAX / 86_400 + 1);
    }
}
