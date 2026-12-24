use crate::catalog::{Catalog, EmailCheck};
use crate::models::{Confidence, Decision, Finding, FindingKind, ItemStatus};
use crate::net_guard::{
    escape_json_string_content, percent_encode_url_component, read_bytes_strict, read_text_bounded,
    sanitize_header_value, ssrf_safe_redirect_policy, MAX_API_JSON_BYTES, MAX_PROBE_BODY_BYTES,
};
use crate::url_guard::validate_domain_https_url;
use crate::vault::{enrich_finding, make_finding_id};
use chrono::Utc;
use reqwest::Client;
use serde::Deserialize;
use sha2::{Digest, Sha256};
use std::time::Duration;
use tokio::task::JoinSet;

const XON_DEFAULT_BASE_URL: &str = "https://api.xposedornot.com";
const EMAIL_PROBE_CONCURRENCY: usize = 16;

#[derive(Debug, Deserialize)]
struct XonCheckResponse {
    breaches: Option<Vec<Vec<String>>>,
}

#[derive(Debug, Deserialize)]
struct XonAnalyticsResponse {
    #[serde(rename = "ExposedBreaches")]
    exposed_breaches: Option<XonExposedBreaches>,
}

#[derive(Debug, Deserialize)]
struct XonExposedBreaches {
    breaches_details: Option<Vec<XonBreachDetail>>,
}

#[derive(Debug, Deserialize)]
struct XonBreachDetail {
    breach: Option<String>,
    domain: Option<String>,
    xposed_date: Option<String>,
    xposed_data: Option<String>,
}

fn sha256_hex(input: &str) -> String {
    let mut hasher = Sha256::new();
    hasher.update(input.trim().to_lowercase().as_bytes());
    hex::encode(hasher.finalize())
}

fn is_json_probe(probe: &EmailCheck, body: &str) -> bool {
    if let Some(headers) = &probe.headers
        && headers.iter().any(|(k, v)| {
            k.eq_ignore_ascii_case("content-type") && v.to_ascii_lowercase().contains("json")
        })
    {
        return true;
    }
    let trimmed = body.trim_start();
    trimmed.starts_with('{') || trimmed.starts_with('[')
}

fn encode_probe_body(probe: &EmailCheck, body_template: &str, account_val: &str) -> String {
    if is_json_probe(probe, body_template) {
        let escaped = escape_json_string_content(account_val);
        body_template.replace("{account}", &escaped)
    } else {
        let encoded = percent_encode_url_component(account_val);
        body_template.replace("{account}", &encoded)
    }
}

async fn check_email_probe(client: &Client, probe: &EmailCheck, email: &str) -> Option<String> {
    let account_val = match probe.input_op.as_deref() {
        Some("hash-sha256") => sha256_hex(email),
        _ => email.to_string(),
    };
    let encoded_url_val = percent_encode_url_component(&account_val);
    let url = probe.uri_check.replace("{account}", &encoded_url_val);

    let mut req = match probe.method.to_uppercase().as_str() {
        "POST" => client.post(&url),
        _ => client.get(&url),
    };

    if let Some(headers) = &probe.headers {
        let safe_hdr_account = sanitize_header_value(&account_val);
        for (k, v) in headers {
            let val = sanitize_header_value(&v.replace("{account}", &safe_hdr_account));
            req = req.header(k, val);
        }
    }

    if let Some(body) = &probe.body {
        req = req.body(encode_probe_body(probe, body, &account_val));
    }

    let resp = req.send().await.ok()?;
    let status = resp.status().as_u16();
    if status != probe.e_code {
        return None;
    }

    let need_body = probe
        .m_string
        .as_deref()
        .is_some_and(|s| !s.is_empty())
        || probe
            .e_string
            .as_deref()
            .is_some_and(|s| !s.is_empty());

    if need_body {
        let text = read_text_bounded(resp, MAX_PROBE_BODY_BYTES).await;
        if let Some(m_str) = &probe.m_string
            && !m_str.is_empty()
            && text.contains(m_str)
        {
            return None;
        }
        if let Some(e_str) = &probe.e_string
            && !e_str.is_empty()
            && !text.contains(e_str)
        {
            return None;
        }
    }

    Some(if probe.domain == "gravatar.com" {
        format!("https://gravatar.com/{encoded_url_val}")
    } else {
        format!("https://{}", probe.domain)
    })
}

async fn check_xposedornot(
    client: &Client,
    xon_base_url: &str,
    email: &str,
    now: &str,
) -> Vec<Finding> {
    let mut findings = Vec::new();
    let base = xon_base_url.trim_end_matches('/');

    // 1. XposedOrNot public breach analytics (URL-encode email so '+' tags stay intact)
    let analytics_url = url::Url::parse_with_params(
        &format!("{base}/v1/breach-analytics"),
        &[("email", email)],
    )
    .map(|u| u.to_string())
    .unwrap_or_default();

    let mut got_analytics = false;
    if !analytics_url.is_empty()
        && let Ok(resp) = client.get(&analytics_url).send().await
        && resp.status().is_success()
        && let Ok(bytes) = read_bytes_strict(resp, MAX_API_JSON_BYTES).await
        && let Ok(data) = serde_json::from_slice::<XonAnalyticsResponse>(&bytes)
        && let Some(details) = data
            .exposed_breaches
            .and_then(|exp| exp.breaches_details)
    {
        got_analytics = true;
        for d in details {
            let breach_name = d.breach.unwrap_or_else(|| "Unknown".to_string());
            let dom = d
                .domain
                .filter(|s| !s.is_empty())
                .unwrap_or_else(|| breach_name.to_lowercase());
            let date = d.xposed_date.unwrap_or_default();
            let exposed = d.xposed_data.unwrap_or_default();
            let url = validate_domain_https_url(&dom).unwrap_or_default();
            let id = make_finding_id(&FindingKind::Breach, &dom, email);
            findings.push(Finding {
                id,
                kind: FindingKind::Breach,
                identifier: email.to_string(),
                platform: breach_name,
                domain: dom,
                url,
                sources: vec!["xposedornot".to_string()],
                metadata: format!("date={date}; exposed={exposed}"),
                confidence: Confidence::High,
                is_nsfw: false,
                deletion_url: String::new(),
                export_url: String::new(),
                deactivate_url: String::new(),
                difficulty: String::new(),
                deletion_notes: String::new(),
                decision: Decision::Pending,
                status: ItemStatus::Open,
                discovered_at: now.to_string(),
                last_seen_at: None,
                last_verified_at: None,
                verification_status: None,
            });
        }
    }

    // 2. Fallback to check-email sequentially per email when analytics returned no details
    if !got_analytics
        && let Ok(mut check_url) = url::Url::parse(&format!("{base}/v1/check-email/"))
    {
        if let Ok(mut segs) = check_url.path_segments_mut() {
            segs.pop_if_empty().push(email);
        }
        if let Ok(resp) = client.get(check_url).send().await
            && resp.status().is_success()
            && let Ok(bytes) = read_bytes_strict(resp, MAX_API_JSON_BYTES).await
            && let Ok(data) = serde_json::from_slice::<XonCheckResponse>(&bytes)
            && let Some(lists) = data.breaches
        {
            for b in lists.into_iter().flatten() {
                let dom = b.to_lowercase();
                let id = make_finding_id(&FindingKind::Breach, &dom, email);
                findings.push(Finding {
                    id,
                    kind: FindingKind::Breach,
                    identifier: email.to_string(),
                    platform: b,
                    domain: dom,
                    url: String::new(),
                    sources: vec!["xposedornot".to_string()],
                    metadata: "breach detected".to_string(),
                    confidence: Confidence::High,
                    is_nsfw: false,
                    deletion_url: String::new(),
                    export_url: String::new(),
                    deactivate_url: String::new(),
                    difficulty: String::new(),
                    deletion_notes: String::new(),
                    decision: Decision::Pending,
                    status: ItemStatus::Open,
                    discovered_at: now.to_string(),
                    last_seen_at: None,
                    last_verified_at: None,
                    verification_status: None,
                });
            }
        }
    }

    findings
}

async fn run_email_and_breach_scan_with_base(
    catalog: &Catalog,
    emails: &[String],
    xon_base_url: &str,
) -> Vec<Finding> {
    let client = Client::builder()
        .user_agent("FxckPrivicy-Guard/0.2 (Local Privacy Audit)")
        .timeout(Duration::from_secs(12))
        .redirect(ssrf_safe_redirect_policy(5))
        .build()
        .unwrap_or_else(|_| Client::new());

    let mut out = Vec::new();
    let now = Utc::now().format("%Y-%m-%d").to_string();

    for raw_email in emails {
        let email = raw_email.trim();
        if email.is_empty() || !email.contains('@') {
            continue;
        }

        let mut join_set: JoinSet<Vec<Finding>> = JoinSet::new();

        // Spawn XposedOrNot lookup concurrently with the email probes (analytics -> check-email stays sequential)
        {
            let client_c = client.clone();
            let base_c = xon_base_url.to_string();
            let email_c = email.to_string();
            let now_c = now.clone();
            join_set.spawn(async move { check_xposedornot(&client_c, &base_c, &email_c, &now_c).await });
        }

        // Run all email probes with bounded JoinSet concurrency
        for probe in catalog.email_checks() {
            while join_set.len() > EMAIL_PROBE_CONCURRENCY {
                if let Some(Ok(mut items)) = join_set.join_next().await {
                    for f in items.drain(..) {
                        out.push(enrich_finding(f, catalog));
                    }
                }
            }

            let client_c = client.clone();
            let probe_c = probe.clone();
            let email_c = email.to_string();
            let now_c = now.clone();

            join_set.spawn(async move {
                if let Some(profile_url) = check_email_probe(&client_c, &probe_c, &email_c).await {
                    let id = make_finding_id(&FindingKind::Email, &probe_c.domain, &email_c);
                    vec![Finding {
                        id,
                        kind: FindingKind::Email,
                        identifier: email_c,
                        platform: probe_c.name,
                        domain: probe_c.domain,
                        url: profile_url,
                        sources: vec!["rust_email_probe".to_string()],
                        metadata: format!("category={}", probe_c.category),
                        confidence: Confidence::High,
                        is_nsfw: probe_c.category.contains("NSFW"),
                        deletion_url: String::new(),
                        export_url: String::new(),
                        deactivate_url: String::new(),
                        difficulty: String::new(),
                        deletion_notes: String::new(),
                        decision: Decision::Pending,
                        status: ItemStatus::Open,
                        discovered_at: now_c,
                        last_seen_at: None,
                        last_verified_at: None,
                        verification_status: None,
                    }]
                } else {
                    Vec::new()
                }
            });
        }

        while let Some(res) = join_set.join_next().await {
            if let Ok(items) = res {
                for f in items {
                    out.push(enrich_finding(f, catalog));
                }
            }
        }
    }

    out
}

pub async fn run_email_and_breach_scan(catalog: &Catalog, emails: &[String]) -> Vec<Finding> {
    run_email_and_breach_scan_with_base(catalog, emails, XON_DEFAULT_BASE_URL).await
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    #[test]
    fn encodes_json_and_form_probe_bodies_safely() {
        let mut json_headers = HashMap::new();
        json_headers.insert("Content-Type".to_string(), "application/json".to_string());
        let json_probe = EmailCheck {
            name: "Notion".into(),
            domain: "notion.so".into(),
            uri_check: "https://example.com".into(),
            method: "POST".into(),
            body: Some("{\"email\":\"{account}\"}".into()),
            headers: Some(json_headers),
            e_code: 200,
            e_string: None,
            m_string: None,
            m_code: None,
            category: "misc".into(),
            input_op: None,
        };
        let tricky = "a\"b\\c\n@example.com";
        let rendered_json = encode_probe_body(&json_probe, json_probe.body.as_deref().unwrap(), tricky);
        let parsed: serde_json::Value = serde_json::from_str(&rendered_json).expect("valid JSON body");
        assert_eq!(parsed["email"], tricky);

        let form_probe = EmailCheck {
            name: "FormSite".into(),
            domain: "form.example".into(),
            uri_check: "https://example.com".into(),
            method: "POST".into(),
            body: Some("email={account}&x=1".into()),
            headers: None,
            e_code: 200,
            e_string: None,
            m_string: None,
            m_code: None,
            category: "misc".into(),
            input_op: None,
        };
        let rendered_form = encode_probe_body(
            &form_probe,
            form_probe.body.as_deref().unwrap(),
            "user+tag&admin=1@example.com",
        );
        assert!(!rendered_form.contains("admin=1"));
        assert!(rendered_form.ends_with("&x=1"));
    }

    #[tokio::test]
    async fn email_probes_run_concurrently_and_xon_fallback_and_domain_validation_work() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();

        let server = tokio::spawn(async move {
            loop {
                let Ok((mut sock, _)) = listener.accept().await else {
                    break;
                };
                tokio::spawn(async move {
                    let mut buf = [0u8; 2048];
                    let n = sock.read(&mut buf).await.unwrap_or(0);
                    let req = String::from_utf8_lossy(&buf[..n]);

                    if req.contains("GET /probe/") {
                        // Sleep 120ms per probe; 8 probes sequentially would take ~960ms,
                        // concurrently they complete in ~150ms.
                        tokio::time::sleep(Duration::from_millis(120)).await;
                        let body = "account_exists";
                        let resp = format!(
                            "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                            body.len(),
                            body
                        );
                        let _ = sock.write_all(resp.as_bytes()).await;
                    } else if req.contains("GET /v1/breach-analytics") {
                        // Return 404 to trigger fallback to /v1/check-email/
                        let resp = "HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
                        let _ = sock.write_all(resp.as_bytes()).await;
                    } else if req.contains("GET /v1/check-email/") {
                        let body = r#"{"breaches":[["FallbackBreach"]]}"#;
                        let resp = format!(
                            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                            body.len(),
                            body
                        );
                        let _ = sock.write_all(resp.as_bytes()).await;
                    } else if req.contains("GET /bad-domain/v1/breach-analytics") {
                        let body = r#"{"ExposedBreaches":{"breaches_details":[{"breach":"Bad","domain":"evil.com/phish?x=1","xposed_date":"2025","xposed_data":"Email"},{"breach":"Good","domain":"good.example","xposed_date":"2025","xposed_data":"Email"}]}}"#;
                        let resp = format!(
                            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                            body.len(),
                            body
                        );
                        let _ = sock.write_all(resp.as_bytes()).await;
                    }
                });
            }
        });

        let probes: Vec<EmailCheck> = (0..8)
            .map(|i| EmailCheck {
                name: format!("Probe{i}"),
                domain: format!("probe{i}.example"),
                uri_check: format!("http://{addr}/probe/{i}?email={{account}}"),
                method: "GET".into(),
                body: None,
                headers: None,
                e_code: 200,
                e_string: Some("account_exists".into()),
                m_string: None,
                m_code: Some(404),
                category: "misc".into(),
                input_op: None,
            })
            .collect();

        let catalog = Catalog::from_test_parts(Vec::new(), probes);
        let start = std::time::Instant::now();
        let findings = run_email_and_breach_scan_with_base(
            &catalog,
            &["alice@example.com".to_string()],
            &format!("http://{addr}"),
        )
        .await;
        let elapsed = start.elapsed();

        assert!(
            elapsed < Duration::from_millis(600),
            "8 email probes should execute concurrently (took {elapsed:?})"
        );
        assert_eq!(findings.len(), 9);
        assert!(findings
            .iter()
            .any(|f| f.kind == FindingKind::Breach && f.platform == "FallbackBreach"));

        // Verify malformed API domains do not produce invalid https:// URLs
        let empty_cat = Catalog::from_test_parts(Vec::new(), Vec::new());
        let breach_findings = run_email_and_breach_scan_with_base(
            &empty_cat,
            &["alice@example.com".to_string()],
            &format!("http://{addr}/bad-domain"),
        )
        .await;
        let bad = breach_findings.iter().find(|f| f.platform == "Bad").unwrap();
        assert!(bad.url.is_empty(), "malformed API domain must produce empty URL");
        let good = breach_findings.iter().find(|f| f.platform == "Good").unwrap();
        assert_eq!(good.url, "https://good.example");

        server.abort();
    }
}
