use url::{Host, Url};

/// Validates that `raw` is a well-formed `http://` or `https://` URL with a valid host
/// and contains no ASCII/Unicode control characters.
pub fn validate_http_url(raw: &str) -> Result<String, String> {
    if raw.chars().any(|c| c.is_control()) {
        return Err("URL contains control characters".to_string());
    }
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err("URL is empty".to_string());
    }
    let parsed = Url::parse(trimmed).map_err(|e| format!("Invalid URL: {e}"))?;
    match parsed.scheme() {
        "http" | "https" => {}
        scheme => {
            return Err(format!(
                "Disallowed URL scheme '{scheme}' (only http/https permitted)"
            ));
        }
    }
    match parsed.host() {
        Some(Host::Domain(d)) if !d.is_empty() => {}
        Some(Host::Ipv4(_)) | Some(Host::Ipv6(_)) => {}
        _ => return Err("URL is missing a valid host".to_string()),
    }
    Ok(trimmed.to_string())
}

/// Validates an external API-provided domain and formats it as `https://{domain}`
/// only if it contains a dot, has no whitespace/path/userinfo injection, and parses
/// cleanly as a bare HTTPS host URL.
pub fn validate_domain_https_url(domain: &str) -> Option<String> {
    if domain.chars().any(|c| c.is_control() || c.is_whitespace()) {
        return None;
    }
    let trimmed = domain.trim();
    if trimmed.is_empty()
        || !trimmed.contains('.')
        || trimmed.contains('/')
        || trimmed.contains('\\')
        || trimmed.contains('@')
        || trimmed.contains('?')
        || trimmed.contains('#')
    {
        return None;
    }
    let candidate = format!("https://{trimmed}");
    let parsed = Url::parse(&candidate).ok()?;
    if parsed.scheme() != "https"
        || !parsed.username().is_empty()
        || parsed.password().is_some()
        || parsed.path() != "/"
        || parsed.query().is_some()
        || parsed.fragment().is_some()
    {
        return None;
    }
    match parsed.host() {
        Some(Host::Domain(d)) if !d.is_empty() && d.contains('.') => Some(candidate),
        _ => None,
    }
}

/// Validates a URL before passing it to an OS external handler (`open::that`).
/// Allows `http` and `https` by default, and permits `mailto` only when `allow_mailto` is true.
pub fn validate_external_url(raw: &str, allow_mailto: bool) -> Result<String, String> {
    if raw.chars().any(|c| c.is_control()) {
        return Err("URL contains control characters".to_string());
    }
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err("URL is empty".to_string());
    }
    let parsed = Url::parse(trimmed).map_err(|e| format!("Invalid URL: {e}"))?;
    match parsed.scheme() {
        "http" | "https" => validate_http_url(trimmed),
        "mailto" if allow_mailto => {
            let recipient = parsed.path().trim();
            if recipient.is_empty() || !recipient.contains('@') {
                return Err("mailto URL is missing a valid recipient".to_string());
            }
            Ok(trimmed.to_string())
        }
        scheme => Err(format!("Blocked unsafe URL scheme '{scheme}'")),
    }
}

/// Formats a validated HTTP/HTTPS URL as a Markdown link `[label](escaped_url)`,
/// escaping characters that could break Markdown link syntax. Returns `"-"` if invalid.
pub fn format_markdown_link(label: &str, raw_url: &str) -> String {
    match validate_http_url(raw_url) {
        Ok(valid) => {
            let escaped = valid
                .replace(' ', "%20")
                .replace('(', "%28")
                .replace(')', "%29")
                .replace('<', "%3C")
                .replace('>', "%3E");
            format!("[{label}]({escaped})")
        }
        Err(_) => "-".to_string(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn http_validator_accepts_valid_and_rejects_unsafe() {
        assert_eq!(
            validate_http_url("https://example.com/user").unwrap(),
            "https://example.com/user"
        );
        assert_eq!(
            validate_http_url("http://example.com:8080/path?a=1").unwrap(),
            "http://example.com:8080/path?a=1"
        );
        assert!(validate_http_url("javascript:alert(1)").is_err());
        assert!(validate_http_url("file:///etc/passwd").is_err());
        assert!(validate_http_url("cmd:/c calc").is_err());
        assert!(validate_http_url("mailto:privacy@example.com").is_err());
        assert!(validate_http_url("/relative/path").is_err());
        assert!(validate_http_url("https://example.com/\r\nInjected").is_err());
        assert!(validate_http_url("https://").is_err());
    }

    #[test]
    fn external_validator_gates_mailto() {
        assert!(validate_external_url("https://example.com", false).is_ok());
        assert!(validate_external_url("mailto:privacy@example.com", false).is_err());
        assert!(validate_external_url("mailto:privacy@example.com?subject=GDPR", true).is_ok());
        assert!(validate_external_url("mailto:", true).is_err());
        assert!(validate_external_url("file:///C:/Windows/win.ini", true).is_err());
        assert!(validate_external_url("javascript:alert(1)", true).is_err());
        assert!(validate_external_url("relative/file.html", false).is_err());
    }

    #[test]
    fn markdown_link_escapes_delimiters_and_strips_unsafe() {
        assert_eq!(
            format_markdown_link("Profile", "https://en.wikipedia.org/wiki/Foo_(bar)"),
            "[Profile](https://en.wikipedia.org/wiki/Foo_%28bar%29)"
        );
        assert_eq!(format_markdown_link("Profile", "javascript:alert(1)"), "-");
        assert_eq!(format_markdown_link("Delete", "file:///etc/passwd"), "-");
    }

    #[test]
    fn domain_https_url_rejects_malformed_domains() {
        assert_eq!(
            validate_domain_https_url("example.com"),
            Some("https://example.com".to_string())
        );
        assert_eq!(validate_domain_https_url("nodot"), None);
        assert_eq!(validate_domain_https_url("evil.com/phish"), None);
        assert_eq!(validate_domain_https_url("user@evil.com"), None);
        assert_eq!(validate_domain_https_url("evil.com?q=1"), None);
        assert_eq!(validate_domain_https_url("evil.com\nfoo"), None);
    }
}
