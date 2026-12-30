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
pub fn parse_webhook_url(url: &str) -> Option<(bool, String, u16, String)> {
    let (https, rest) = url
        .strip_prefix("https://")
        .map(|r| (true, r))
        .or_else(|| url.strip_prefix("http://").map(|r| (false, r)))?;
    let (hostport, path) = match rest.find('/') {
        Some(i) => (&rest[..i], &rest[i..]),
        None => (rest, "/"),
    };
    if hostport.is_empty()
        || (!hostport.contains('.') && !hostport.eq_ignore_ascii_case("localhost"))
    {
        return None;
    }
    let (host, port) = match hostport.rsplit_once(':') {
        Some((h, p)) => {
            let port: u16 = p.parse().ok()?;
            if port == 0 || h.is_empty() {
                return None;
            }
            (h.to_string(), port)
        }
        None => (hostport.to_string(), if https { 443 } else { 80 }),
    };
    Some((https, host, port, path.to_string()))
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

/// POST `payload` (validated JSON) to the webhook URL. Returns the HTTP status
/// code; ok = 2xx. Errors are redacted — never include the raw URL or payload.
#[tauri::command]
pub async fn notify_webhook(url: String, payload: String) -> Result<WebhookResult, String> {
    if payload.len() > MAX_WEBHOOK_PAYLOAD_BYTES {
        return Err("webhook payload exceeded the 256 KiB limit".to_string());
    }
    let (https, host, port, path) =
        parse_webhook_url(&url).ok_or_else(|| "invalid webhook url".to_string())?;
    serde_json::from_str::<serde_json::Value>(&payload)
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
        use rustls_pki_types::ServerName;
        // Owned ('static) name so the TLS connection does not borrow `host`.
        let server_name = ServerName::try_from(host.clone())
            .map_err(|_| "invalid webhook hostname for TLS".to_string())?;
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
        return post_json(tls, &host, &path, &payload).await;
    }
    post_json(stream, &host, &path, &payload).await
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
            server.write_all(response.as_bytes()).await.expect("write headers");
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
    fn rejects_bad_urls() {
        assert!(parse_webhook_url("ftp://x.example/").is_none());
        assert!(parse_webhook_url("https://nohost").is_none());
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
}
