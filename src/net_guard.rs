use anyhow::Result;
use reqwest::redirect::Policy;
use reqwest::Response;
use std::net::{IpAddr, ToSocketAddrs};
use url::Host;

/// Default maximum decompressed bytes read for HTML/text scanner probes (512 KiB).
pub const MAX_PROBE_BODY_BYTES: usize = 512 * 1024;
/// Default maximum decompressed bytes read for structured JSON API responses (2 MiB).
pub const MAX_API_JSON_BYTES: usize = 2 * 1024 * 1024;
/// Default maximum bytes read for HTTP error diagnostics (64 KiB).
#[allow(dead_code)]
pub const MAX_ERROR_BODY_BYTES: usize = 64 * 1024;

/// Reads a response body up to `max_bytes` of decompressed data and stops reading early.
/// Intended for HTML/text scanner probes where inspecting the prefix is sufficient.
pub async fn read_text_bounded(mut resp: Response, max_bytes: usize) -> String {
    let cap_hint = resp
        .content_length()
        .map(|len| (len as usize).min(max_bytes))
        .unwrap_or_else(|| max_bytes.min(16 * 1024));
    let mut buf = Vec::with_capacity(cap_hint);

    while buf.len() < max_bytes {
        match resp.chunk().await {
            Ok(Some(chunk)) => {
                let remaining = max_bytes - buf.len();
                if chunk.len() >= remaining {
                    buf.extend_from_slice(&chunk[..remaining]);
                    break;
                }
                buf.extend_from_slice(&chunk);
            }
            Ok(None) | Err(_) => break,
        }
    }

    String::from_utf8_lossy(&buf).into_owned()
}

/// Strictly reads a response body up to `max_bytes` of decompressed data.
/// Rejects early if `Content-Length` exceeds `max_bytes` or if streamed chunks exceed `max_bytes`.
pub async fn read_bytes_strict(mut resp: Response, max_bytes: usize) -> Result<Vec<u8>> {
    if let Some(len) = resp.content_length()
        && len > max_bytes as u64
    {
        anyhow::bail!(
            "HTTP response Content-Length ({len} bytes) exceeded limit of {max_bytes} bytes"
        );
    }

    let cap_hint = resp
        .content_length()
        .map(|len| (len as usize).min(max_bytes))
        .unwrap_or_else(|| max_bytes.min(16 * 1024));
    let mut buf = Vec::with_capacity(cap_hint);

    while let Some(chunk) = resp.chunk().await? {
        if buf.len().saturating_add(chunk.len()) > max_bytes {
            anyhow::bail!("HTTP response body exceeded limit of {max_bytes} bytes");
        }
        buf.extend_from_slice(&chunk);
    }

    Ok(buf)
}

/// Returns true if `ip` belongs to loopback, private, link-local, unspecified,
/// broadcast, multicast, CGNAT, documentation, or IPv4-mapped forbidden ranges.
pub fn is_forbidden_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            let octets = v4.octets();
            let is_cgnat = octets[0] == 100 && (octets[1] & 0b1100_0000) == 64;
            v4.is_loopback()
                || v4.is_private()
                || v4.is_link_local()
                || v4.is_unspecified()
                || v4.is_broadcast()
                || v4.is_multicast()
                || v4.is_documentation()
                || is_cgnat
        }
        IpAddr::V6(v6) => {
            if let Some(v4) = v6.to_ipv4_mapped() {
                return is_forbidden_ip(IpAddr::V4(v4));
            }
            let seg0 = v6.segments()[0];
            let is_unique_local = (seg0 & 0xfe00) == 0xfc00;
            let is_link_local = (seg0 & 0xffc0) == 0xfe80;
            v6.is_loopback()
                || v6.is_unspecified()
                || v6.is_multicast()
                || is_unique_local
                || is_link_local
        }
    }
}

fn resolve_host_ips(host: &str, port: u16) -> std::io::Result<Vec<IpAddr>> {
    let resolve = || {
        (host, port)
            .to_socket_addrs()
            .map(|iter| iter.map(|sa| sa.ip()).collect())
    };
    match tokio::runtime::Handle::try_current() {
        Ok(handle) if handle.runtime_flavor() == tokio::runtime::RuntimeFlavor::MultiThread => {
            tokio::task::block_in_place(resolve)
        }
        _ => resolve(),
    }
}

/// Returns a `reqwest::redirect::Policy` that allows only `http` and `https`,
/// caps redirects at `max_hops`, and rejects redirects to loopback, private,
/// link-local, unspecified, or multicast IP addresses (including DNS-resolved hosts).
pub fn ssrf_safe_redirect_policy(max_hops: usize) -> Policy {
    Policy::custom(move |attempt| {
        if attempt.previous().len() >= max_hops {
            return attempt.error("too many redirects");
        }
        let url = attempt.url();
        match url.scheme() {
            "http" | "https" => {}
            _ => return attempt.error("redirect to non-HTTP scheme blocked"),
        }

        match url.host() {
            None => attempt.error("redirect URL missing host"),
            Some(Host::Ipv4(v4)) => {
                if is_forbidden_ip(IpAddr::V4(v4)) {
                    attempt.error("redirect to private or local IP blocked")
                } else {
                    attempt.follow()
                }
            }
            Some(Host::Ipv6(v6)) => {
                if is_forbidden_ip(IpAddr::V6(v6)) {
                    attempt.error("redirect to private or local IP blocked")
                } else {
                    attempt.follow()
                }
            }
            Some(Host::Domain(domain)) => {
                let lower = domain.to_ascii_lowercase();
                if lower == "localhost" || lower.ends_with(".localhost") {
                    return attempt.error("redirect to localhost blocked");
                }
                let port = url.port_or_known_default().unwrap_or(80);
                match resolve_host_ips(domain, port) {
                    Ok(ips) if !ips.is_empty() => {
                        if ips.into_iter().any(is_forbidden_ip) {
                            attempt.error("redirect host resolved to private or local IP")
                        } else {
                            attempt.follow()
                        }
                    }
                    _ => attempt.error("redirect host DNS resolution failed"),
                }
            }
        }
    })
}

/// Percent-encodes a value for safe inclusion in URL path segments, query values,
/// and `application/x-www-form-urlencoded` bodies (RFC 3986 unreserved characters pass through).
pub fn percent_encode_url_component(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for &b in input.as_bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~') {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

/// Escapes a string so it can be safely interpolated inside a JSON string literal (`"...{val}..."`).
pub fn escape_json_string_content(input: &str) -> String {
    match serde_json::to_string(input) {
        Ok(quoted) if quoted.len() >= 2 => quoted[1..quoted.len() - 1].to_string(),
        _ => String::new(),
    }
}

/// Strips ASCII/Unicode control characters (including CR, LF, NUL) before placing a value in an HTTP header.
pub fn sanitize_header_value(input: &str) -> String {
    input.chars().filter(|c| !c.is_control()).collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use flate2::write::GzEncoder;
    use flate2::Compression;
    use std::io::Write;
    use std::net::{Ipv4Addr, Ipv6Addr};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    #[test]
    fn forbidden_ip_classification_blocks_private_and_allows_public() {
        assert!(is_forbidden_ip(IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1))));
        assert!(is_forbidden_ip(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1))));
        assert!(is_forbidden_ip(IpAddr::V4(Ipv4Addr::new(172, 16, 0, 1))));
        assert!(is_forbidden_ip(IpAddr::V4(Ipv4Addr::new(192, 168, 1, 1))));
        assert!(is_forbidden_ip(IpAddr::V4(Ipv4Addr::new(169, 254, 169, 254))));
        assert!(is_forbidden_ip(IpAddr::V4(Ipv4Addr::new(100, 64, 0, 1))));
        assert!(is_forbidden_ip(IpAddr::V4(Ipv4Addr::new(0, 0, 0, 0))));
        assert!(is_forbidden_ip(IpAddr::V4(Ipv4Addr::new(224, 0, 0, 1))));
        assert!(is_forbidden_ip(IpAddr::V6(Ipv6Addr::LOCALHOST)));
        assert!(is_forbidden_ip(IpAddr::V6(Ipv6Addr::UNSPECIFIED)));
        assert!(is_forbidden_ip(IpAddr::V6(
            "::ffff:127.0.0.1".parse().unwrap()
        )));
        assert!(is_forbidden_ip(IpAddr::V6("fe80::1".parse().unwrap())));
        assert!(is_forbidden_ip(IpAddr::V6("fc00::1".parse().unwrap())));

        assert!(!is_forbidden_ip(IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34))));
        assert!(!is_forbidden_ip(IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1))));
        assert!(!is_forbidden_ip(IpAddr::V6(
            "2606:2800:220:1:248:1893:25c8:1946".parse().unwrap()
        )));
    }

    #[test]
    fn context_aware_encoders_handle_special_chars() {
        let evil = "a?b&c#d\"e\\f\r\ng";
        let url_enc = percent_encode_url_component(evil);
        assert!(!url_enc.contains('?'));
        assert!(!url_enc.contains('&'));
        assert!(!url_enc.contains('#'));
        assert!(!url_enc.contains('\r'));
        assert!(!url_enc.contains('\n'));
        assert_eq!(percent_encode_url_component("alice_2026-test.1"), "alice_2026-test.1");

        let json_enc = escape_json_string_content(evil);
        let wrapped = format!("{{\"email\":\"{json_enc}\"}}");
        let parsed: serde_json::Value = serde_json::from_str(&wrapped).expect("valid JSON");
        assert_eq!(parsed["email"], evil);

        let hdr = sanitize_header_value("user\r\nX-Evil: 1");
        assert_eq!(hdr, "userX-Evil: 1");
    }

    #[tokio::test]
    async fn bounded_readers_cap_large_and_gzip_bodies() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();

        let server = tokio::spawn(async move {
            for _ in 0..2 {
                let (mut sock, _) = listener.accept().await.unwrap();
                let mut req_buf = [0u8; 1024];
                let _ = sock.read(&mut req_buf).await;

                // Compress 256 KiB of 'A' into a tiny gzip payload
                let raw = vec![b'A'; 256 * 1024];
                let mut encoder = GzEncoder::new(Vec::new(), Compression::default());
                encoder.write_all(&raw).unwrap();
                let gz = encoder.finish().unwrap();

                let header = format!(
                    "HTTP/1.1 200 OK\r\nContent-Encoding: gzip\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    gz.len()
                );
                let _ = sock.write_all(header.as_bytes()).await;
                let _ = sock.write_all(&gz).await;
            }
        });

        let client = reqwest::Client::new();
        let resp1 = client.get(format!("http://{addr}/")).send().await.unwrap();
        let truncated = read_text_bounded(resp1, 4096).await;
        assert_eq!(truncated.len(), 4096);

        let resp2 = client.get(format!("http://{addr}/")).send().await.unwrap();
        let strict = read_bytes_strict(resp2, 4096).await;
        assert!(strict.is_err(), "gzip-decompressed body exceeding cap must fail");

        server.await.unwrap();
    }

    #[tokio::test]
    async fn ssrf_redirect_policy_blocks_local_and_link_local_targets() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();

        let targets = vec![
            format!("http://127.0.0.1:{}/secret", addr.port()),
            format!("http://[::1]:{}/secret", addr.port()),
            "http://169.254.169.254/latest/meta-data/".to_string(),
            format!("http://localhost:{}/secret", addr.port()),
        ];
        let targets_srv = targets.clone();

        let server = tokio::spawn(async move {
            for loc in targets_srv {
                let (mut sock, _) = listener.accept().await.unwrap();
                let mut req_buf = [0u8; 1024];
                let _ = sock.read(&mut req_buf).await;
                let resp = format!(
                    "HTTP/1.1 302 Found\r\nLocation: {loc}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                );
                let _ = sock.write_all(resp.as_bytes()).await;
            }
        });

        let client = reqwest::Client::builder()
            .redirect(ssrf_safe_redirect_policy(5))
            .build()
            .unwrap();

        for (idx, target) in targets.iter().enumerate() {
            let res = client
                .get(format!("http://{addr}/redirect/{idx}"))
                .send()
                .await;
            assert!(
                res.is_err(),
                "redirect to {target} should have been blocked"
            );
        }

        server.await.unwrap();
    }
}
