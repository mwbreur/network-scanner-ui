// Webhook alert delivery (issue #171): generic JSON POST over plain TCP/HTTP
// or HTTPS via the already-pinned rustls stack — no new heavy dependencies.
// Secrets are redacted from every error string; the webhook URL is never
// logged verbatim. Unit-tested for URL parsing and redaction (offline).

use serde::Serialize;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

const MAX_WEBHOOK_PAYLOAD_BYTES: usize = 256 * 1024;
const MAX_WEBHOOK_RESPONSE_BYTES: usize = 64 * 1024;

#[derive(Serialize, Clone, Debug)]
#[serde(rename_all = "camelCase")]
pub struct WebhookResult {
    pub status: u16,
    pub ok: bool,
}

/// Parse `scheme://host[:port]/path` into (https, host, port, path). Pure.
/// Returns None for anything unparseable — callers map that to a redacted error.
pub fn parse_webhook_url(raw: &str) -> Option<(bool, String, u16, String)> {
    let parsed = url::Url::parse(raw).ok()?;
    // URL userinfo was never a supported authentication mechanism; reject it
    // rather than silently ignoring credentials or leaking them in Host.
    if !parsed.username().is_empty() || parsed.password().is_some() {
        return None;
    }
    let https = match parsed.scheme() {
        "https" => true,
        "http" => false,
        _ => return None,
    };
    let host = match parsed.host()? {
        url::Host::Domain(domain) => domain.to_string(),
        url::Host::Ipv4(address) => address.to_string(),
        url::Host::Ipv6(address) => address.to_string(),
    };
    let port = parsed.port_or_known_default()?;
    if port == 0 {
        return None;
    }
    let mut path = parsed.path().to_string();
    if path.is_empty() {
        path.push('/');
    }
    if let Some(query) = parsed.query() {
        path.push('?');
        path.push_str(query);
    }
    Some((https, host, port, path))
}

/// Build a verified-TLS server name for either DNS names or IP literals.
fn webhook_server_name(host: &str) -> Result<rustls_pki_types::ServerName<'static>, String> {
    if let Ok(address) = host.parse::<std::net::IpAddr>() {
        Ok(rustls_pki_types::ServerName::from(address))
    } else {
        rustls_pki_types::ServerName::try_from(host.to_string())
            .map_err(|_| "invalid webhook hostname for TLS".to_string())
    }
}

/// Format the HTTP Host header, retaining non-default ports and IPv6 brackets.
fn webhook_host_header(host: &str, port: u16, https: bool) -> String {
    let authority = if host.parse::<std::net::Ipv6Addr>().is_ok() {
        format!("[{host}]")
    } else {
        host.to_string()
    };
    let default_port = if https { 443 } else { 80 };
    if port == default_port {
        authority
    } else {
        format!("{authority}:{port}")
    }
}

/// Redact secret-bearing values: `token=…`, `secret=…`, `key=…`, `password=…`,
/// `auth=…` (query params) and `user:pass@` userinfo in URLs. Pure + tested.
pub fn redact_secrets(text: &str) -> String {
    const KEYS: [&str; 5] = ["token=", "secret=", "key=", "password=", "auth="];
    let bytes = text.as_bytes();
    let mut out = String::with_capacity(text.len());
    let mut i = 0;
    while i < bytes.len() {
        // userinfo password: mask `user:pass@` inside an authority section.
        if bytes[i] == b'/' && i + 1 < bytes.len() && bytes[i + 1] == b'/' {
            out.push_str("//");
            i += 2;
            let seg_start = out.len();
            while i < bytes.len() && !matches!(bytes[i], b'/' | b'?' | b'#') {
                if bytes[i] == b'@' {
                    // has a colon before the @? mask everything up to it.
                    if let Some(colon) = out[seg_start..].find(':') {
                        out.truncate(seg_start + colon);
                        out.push_str(":***");
                    }
                    break;
                }
                let ch = text[i..].chars().next().expect("valid UTF-8 boundary");
                out.push(ch);
                i += ch.len_utf8();
            }
            continue;
        }
        let mut key_len = None;
        for key in KEYS {
            if i + key.len() <= bytes.len()
                && bytes[i..i + key.len()].eq_ignore_ascii_case(key.as_bytes())
            {
                key_len = Some(key.len());
                break;
            }
        }
        if let Some(kl) = key_len {
            out.push_str(&text[i..i + kl]);
            out.push_str("***");
            i += kl;
            while i < bytes.len() && bytes[i] != b'&' && !matches!(bytes[i], b' ' | b'"' | b'\'') {
                i += 1;
            }
            continue;
        }
        let ch = text[i..].chars().next().expect("valid UTF-8 boundary");
        out.push(ch);
        i += ch.len_utf8();
    }
    out
}

/// Shared write/read for either a plain or TLS-wrapped stream; generic so the
/// https/plain branch types unify without trait-object boxing.
async fn post_json<S>(
    mut stream: S,
    host: &str,
    path: &str,
    payload: &str,
) -> Result<WebhookResult, String>
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
{
    let mut req = format!(
        "POST {path} HTTP/1.1\r\nHost: {host}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        payload.len()
    );
    req.push_str(payload);
    tokio::time::timeout(Duration::from_secs(10), stream.write_all(req.as_bytes()))
        .await
        .map_err(|_| "webhook write timed out".to_string())?
        .map_err(|e| format!("webhook write failed: {}", redact_secrets(&e.to_string())))?;

    // A timeout alone does not bound memory if the endpoint streams data
    // continuously. Read at most one byte beyond the cap so oversize responses
    // are detected without buffering the complete body.
    let mut resp = Vec::with_capacity(4096);
    let mut bounded = stream.take((MAX_WEBHOOK_RESPONSE_BYTES + 1) as u64);
    tokio::time::timeout(Duration::from_secs(15), bounded.read_to_end(&mut resp))
        .await
        .map_err(|_| "webhook response timed out".to_string())?
        .map_err(|e| format!("webhook read failed: {}", redact_secrets(&e.to_string())))?;
    if resp.len() > MAX_WEBHOOK_RESPONSE_BYTES {
        return Err("webhook response exceeded the 64 KiB limit".to_string());
    }
    let status_line = String::from_utf8_lossy(&resp)
        .lines()
        .next()
        .unwrap_or("")
        .to_string();
    let code: u16 = status_line
        .split_whitespace()
        .nth(1)
        .and_then(|t| t.parse().ok())
        .unwrap_or(0);
    Ok(WebhookResult {
        ok: (200..300).contains(&code),
        status: code,
    })
}

// ---- OS credential store for the webhook URL (#209) ------------------------
//
// Mirrors the SNMP community pattern (#199): the full URL — which may embed
// a secret in its path or query — lives in the OS credential store under the
// same service name, a different account. The renderer keeps only a
// reference flag + display host; delivery reads the URL here in Rust, so it
// never crosses IPC back into the webview.

pub const WEBHOOK_KEYRING_ACCOUNT: &str = "webhook-url";

/// Real OS store: macOS Keychain, Windows Credential Manager, Linux Secret
/// Service (D-Bus). A missing/unavailable store surfaces as Err so callers
/// can fall back deliberately instead of crashing.
pub struct OsWebhookSecretBackend;

impl OsWebhookSecretBackend {
    fn entry(&self) -> Result<keyring::Entry, String> {
        keyring::Entry::new(crate::snmp::KEYRING_SERVICE, WEBHOOK_KEYRING_ACCOUNT)
            .map_err(|e| e.to_string())
    }
}

impl crate::snmp::SecretBackend for OsWebhookSecretBackend {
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

/// Store or clear the webhook URL. Returns true when a URL is now stored.
/// An invalid URL is rejected before anything is written; clearing is
/// best-effort (an absent entry is not an error, mirroring #199).
pub fn place_webhook_url(
    backend: &dyn crate::snmp::SecretBackend,
    url: Option<&str>,
) -> Result<bool, String> {
    match url {
        Some(raw) if !raw.trim().is_empty() => {
            let raw = raw.trim();
            if parse_webhook_url(raw).is_none() {
                return Err("invalid webhook url".to_string());
            }
            backend.write(raw)?;
            Ok(true)
        }
        _ => {
            let _ = backend.delete();
            Ok(false)
        }
    }
}

/// Save/clear the webhook URL in the OS credential store (#209).
#[tauri::command]
pub fn webhook_url_save(url: Option<String>) -> Result<bool, String> {
    place_webhook_url(&OsWebhookSecretBackend, url.as_deref())
}

/// POST `payload` to the webhook URL held in the OS credential store (#209).
#[tauri::command]
pub async fn notify_webhook_stored(payload: String) -> Result<WebhookResult, String> {
    use crate::snmp::SecretBackend as _;
    let url = OsWebhookSecretBackend
        .read()
        .filter(|u| !u.is_empty())
        .ok_or_else(|| "no webhook URL stored in the OS credential store".to_string())?;
    deliver_webhook(&url, &payload).await
}

/// POST `payload` (validated JSON) to the webhook URL. Returns the HTTP status
/// code; ok = 2xx. Errors are redacted — never include the raw URL or payload.
/// Kept for the local-storage fallback path (browser demo / store unavailable).
#[tauri::command]
pub async fn notify_webhook(url: String, payload: String) -> Result<WebhookResult, String> {
    deliver_webhook(&url, &payload).await
}

async fn deliver_webhook(url: &str, payload: &str) -> Result<WebhookResult, String> {
    if payload.len() > MAX_WEBHOOK_PAYLOAD_BYTES {
        return Err("webhook payload exceeded the 256 KiB limit".to_string());
    }
    let (https, host, port, path) =
        parse_webhook_url(url).ok_or_else(|| "invalid webhook url".to_string())?;
    let host_header = webhook_host_header(&host, port, https);
    serde_json::from_str::<serde_json::Value>(payload)
        .map_err(|_| "webhook payload must be valid JSON".to_string())?;

    let mut addrs = tokio::net::lookup_host((host.as_str(), port))
        .await
        .map_err(|e| format!("dns lookup failed: {}", redact_secrets(&e.to_string())))?;
    let addr = addrs
        .next()
        .ok_or_else(|| "webhook host resolved to no address".to_string())?;
    let stream = tokio::time::timeout(Duration::from_secs(10), TcpStream::connect(addr))
        .await
        .map_err(|_| "webhook connect timed out".to_string())?
        .map_err(|e| format!("connect failed: {}", redact_secrets(&e.to_string())))?;

    if https {
        // Owned ('static) name so the TLS connection does not borrow `host`.
        let server_name = webhook_server_name(&host)?;
        // Verified TLS against OS trust anchors (ring provider pre-installed by
        // run()); no client auth. Never an accept-any verifier — a webhook that
        // carries credentials must not be MITM-able.
        let loaded = rustls_native_certs::load_native_certs();
        if loaded.certs.is_empty() {
            return Err(format!(
                "system trust anchors unavailable ({})",
                redact_secrets(
                    &loaded
                        .errors
                        .first()
                        .map(|e| e.to_string())
                        .unwrap_or_else(|| "no anchors".to_string())
                )
            ));
        }
        // rustls 0.23.48 RootCertStore takes TrustAnchors, not raw CertificateDer;
        // add_parsable_certificates converts each DER cert and skips malformed ones.
        let mut store = rustls::RootCertStore::empty();
        let (added, ignored) = store.add_parsable_certificates(loaded.certs);
        if added == 0 {
            return Err(format!(
                "no usable system trust anchors parsed ({ignored} malformed)"
            ));
        }
        let config = rustls::ClientConfig::builder()
            .with_root_certificates(store)
            .with_no_client_auth();
        let connector = tokio_rustls::TlsConnector::from(std::sync::Arc::new(config));
        let tls = tokio::time::timeout(
            Duration::from_secs(10),
            connector.connect(server_name, stream),
        )
        .await
        .map_err(|_| "TLS handshake timed out".to_string())?
        .map_err(|e| format!("TLS handshake failed: {}", redact_secrets(&e.to_string())))?;
        return post_json(tls, &host_header, &path, payload).await;
    }
    post_json(stream, &host_header, &path, payload).await
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn oversized_payload_is_rejected_before_url_validation_or_network_work() {
        let payload = " ".repeat(MAX_WEBHOOK_PAYLOAD_BYTES + 1);
        let error = notify_webhook("not a URL".to_string(), payload)
            .await
            .expect_err("oversized payload must be rejected");
        assert_eq!(error, "webhook payload exceeded the 256 KiB limit");
    }

    #[tokio::test]
    async fn webhook_response_read_is_bounded() {
        let (client, mut server) = tokio::io::duplex(128 * 1024);
        let server_task = tokio::spawn(async move {
            let mut request = [0u8; 1024];
            let _ = server.read(&mut request).await;
            let response = format!(
                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n",
                MAX_WEBHOOK_RESPONSE_BYTES + 1
            );
            server
                .write_all(response.as_bytes())
                .await
                .expect("write headers");
            server
                .write_all(&vec![b'x'; MAX_WEBHOOK_RESPONSE_BYTES + 1])
                .await
                .expect("write oversized body");
        });

        let error = post_json(client, "hooks.example.com", "/", "{}")
            .await
            .expect_err("oversized response must be rejected");
        assert_eq!(error, "webhook response exceeded the 64 KiB limit");
        server_task.await.expect("mock server task");
    }

    #[test]
    fn parses_https_default_port_and_path() {
        let p = parse_webhook_url("https://hooks.example.com/abc?token=x").unwrap();
        assert_eq!(
            p,
            (
                true,
                "hooks.example.com".to_string(),
                443,
                "/abc?token=x".to_string()
            )
        );
    }

    #[test]
    fn parses_http_explicit_port_and_root_path() {
        let p = parse_webhook_url("http://127.0.0.1:8080/").unwrap();
        assert_eq!(p, (false, "127.0.0.1".to_string(), 8080, "/".to_string()));
    }

    #[test]
    fn accepts_internal_and_ipv6_webhook_hosts() {
        assert_eq!(
            parse_webhook_url("http://grafana:3000/hook"),
            Some((false, "grafana".to_string(), 3000, "/hook".to_string()))
        );
        assert_eq!(
            parse_webhook_url("http://[::1]:8080/hook"),
            Some((false, "::1".to_string(), 8080, "/hook".to_string()))
        );
        assert_eq!(
            parse_webhook_url("https://[2001:db8::1]/hook"),
            Some((true, "2001:db8::1".to_string(), 443, "/hook".to_string()))
        );
    }

    #[test]
    fn query_only_urls_and_fragments_are_normalized() {
        assert_eq!(
            parse_webhook_url("https://hooks.example.com?token=secret#ignored"),
            Some((
                true,
                "hooks.example.com".to_string(),
                443,
                "/?token=secret".to_string()
            ))
        );
        assert_eq!(
            parse_webhook_url("https://hooks.example.com/path?token=x#fragment")
                .unwrap()
                .3,
            "/path?token=x"
        );
    }

    #[test]
    fn tls_server_names_support_dns_and_ip_literals() {
        assert!(webhook_server_name("hooks.example.com").is_ok());
        assert!(webhook_server_name("127.0.0.1").is_ok());
        assert!(webhook_server_name("::1").is_ok());
        assert!(webhook_server_name("2001:db8::1").is_ok());
    }

    #[test]
    fn host_header_keeps_non_default_ports_and_ipv6_brackets() {
        assert_eq!(
            webhook_host_header("hooks.example.com", 8443, true),
            "hooks.example.com:8443"
        );
        assert_eq!(webhook_host_header("::1", 8080, false), "[::1]:8080");
        assert_eq!(
            webhook_host_header("hooks.example.com", 443, true),
            "hooks.example.com"
        );
    }

    #[test]
    fn rejects_bad_urls() {
        assert!(parse_webhook_url("ftp://x.example/").is_none());
        assert!(parse_webhook_url("https://:443/path").is_none());
        assert!(parse_webhook_url("http://hooks.example.com:0/").is_none());
        assert!(parse_webhook_url("https://user:secret@hooks.example.com/hook").is_none());
        assert!(parse_webhook_url("https://localhost:99999/x").is_none());
        assert!(parse_webhook_url("https://host.example:notaport/").is_none());
    }

    #[test]
    fn redacts_query_secrets() {
        let out = redact_secrets("https://h.example/x?a=1&token=abc123&b=2");
        assert_eq!(out, "https://h.example/x?a=1&token=***&b=2");
    }

    #[test]
    fn redacts_userinfo_password() {
        let out = redact_secrets("https://user:s3cret@hooks.example.com/x");
        assert!(!out.contains("s3cret"));
        assert!(out.contains("***"));
    }

    #[test]
    fn redaction_preserves_non_ascii_utf8() {
        let query = redact_secrets("Webhook failed for café 🔒?token=abc123");
        assert_eq!(query, "Webhook failed for café 🔒?token=***");

        let userinfo = redact_secrets("https://münich:päss@hooks.example.com/café");
        assert_eq!(userinfo, "https://münich:***@hooks.example.com/café");
    }

    #[test]
    fn invalid_url_error_is_fixed_not_echoing() {
        // The command maps parse failure to a fixed message; verify the parser
        // itself never succeeds on garbage (no url text survives).
        assert!(parse_webhook_url("garbage").is_none());
    }

    // ---- #209 credential-store placement (fake backend, no real OS store) --

    struct FakeStore {
        value: std::cell::RefCell<Option<String>>,
        available: bool,
    }

    impl crate::snmp::SecretBackend for FakeStore {
        fn read(&self) -> Option<String> {
            self.value.borrow().clone()
        }
        fn write(&self, secret: &str) -> Result<(), String> {
            if !self.available {
                return Err("store unavailable".to_string());
            }
            *self.value.borrow_mut() = Some(secret.to_string());
            Ok(())
        }
        fn delete(&self) -> Result<(), String> {
            if !self.available {
                return Err("store unavailable".to_string());
            }
            *self.value.borrow_mut() = None;
            Ok(())
        }
    }

    fn fake_store(available: bool) -> FakeStore {
        FakeStore {
            value: std::cell::RefCell::new(None),
            available,
        }
    }

    #[test]
    fn place_webhook_url_stores_valid_url_and_clear_removes_it() {
        use crate::snmp::SecretBackend as _;
        let store = fake_store(true);
        let stored = place_webhook_url(&store, Some("https://hooks.example.com/services/abc"))
            .expect("valid URL stores");
        assert!(stored);
        assert_eq!(
            store.read().as_deref(),
            Some("https://hooks.example.com/services/abc")
        );
        let stored = place_webhook_url(&store, None).expect("clear succeeds");
        assert!(!stored);
        assert_eq!(store.read(), None);
        // Clearing again (nothing stored) is not an error.
        assert!(!place_webhook_url(&store, Some("  ")).expect("empty clears"));
    }

    #[test]
    fn place_webhook_url_rejects_invalid_url_without_storing() {
        use crate::snmp::SecretBackend as _;
        let store = fake_store(true);
        let error = place_webhook_url(&store, Some("not a url")).expect_err("invalid rejected");
        assert_eq!(error, "invalid webhook url");
        assert_eq!(store.read(), None);
    }

    #[test]
    fn place_webhook_url_surfaces_unavailable_store_for_fallback() {
        let store = fake_store(false);
        assert!(place_webhook_url(&store, Some("https://hooks.example.com/abc")).is_err());
    }
}
