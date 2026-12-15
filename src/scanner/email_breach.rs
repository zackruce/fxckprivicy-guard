use crate::catalog::{Catalog, EmailCheck};
use crate::models::{Confidence, Decision, Finding, FindingKind, ItemStatus};
use crate::vault::{enrich_finding, make_finding_id};
use chrono::Utc;
use reqwest::Client;
use serde::Deserialize;
use sha2::{Digest, Sha256};
use std::time::Duration;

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

async fn check_email_probe(client: &Client, probe: &EmailCheck, email: &str) -> Option<String> {
    let account_val = match probe.input_op.as_deref() {
        Some("hash-sha256") => sha256_hex(email),
        _ => email.to_string(),
    };
    let url = probe.uri_check.replace("{account}", &account_val);

    let mut req = match probe.method.to_uppercase().as_str() {
        "POST" => client.post(&url),
        _ => client.get(&url),
    };

    if let Some(headers) = &probe.headers {
        for (k, v) in headers {
            req = req.header(k, v.replace("{account}", &account_val));
        }
    }

    if let Some(body) = &probe.body {
        req = req.body(body.replace("{account}", &account_val));
    }

    let resp = req.send().await.ok()?;
    let status = resp.status().as_u16();
    let text = resp.text().await.unwrap_or_default();

    if status != probe.e_code {
        return None;
    }
    if let Some(m_str) = &probe.m_string {
        if !m_str.is_empty() && text.contains(m_str) {
            return None;
        }
    }
    if let Some(e_str) = &probe.e_string {
        if !e_str.is_empty() && !text.contains(e_str) {
            return None;
        }
    }

    Some(if probe.domain == "gravatar.com" {
        format!("https://gravatar.com/{account_val}")
    } else {
        format!("https://{}", probe.domain)
    })
}

pub async fn run_email_and_breach_scan(catalog: &Catalog, emails: &[String]) -> Vec<Finding> {
    let client = Client::builder()
        .user_agent("FxckPrivicy-Guard/0.2 (Local Privacy Audit)")
        .timeout(Duration::from_secs(12))
        .build()
        .unwrap_or_else(|_| Client::new());

    let mut out = Vec::new();
    let now = Utc::now().format("%Y-%m-%d").to_string();

    for raw_email in emails {
        let email = raw_email.trim();
        if email.is_empty() || !email.contains('@') {
            continue;
        }

        // 1. Public email registration probes
        for probe in &catalog.email_checks {
            if let Some(profile_url) = check_email_probe(&client, probe, email).await {
                let id = make_finding_id(&FindingKind::Email, &probe.domain, email);
                out.push(enrich_finding(
                    Finding {
                        id,
                        kind: FindingKind::Email,
                        identifier: email.to_string(),
                        platform: probe.name.clone(),
                        domain: probe.domain.clone(),
                        url: profile_url,
                        sources: vec!["rust_email_probe".to_string()],
                        metadata: format!("category={}", probe.category),
                        confidence: Confidence::High,
                        is_nsfw: probe.category.contains("NSFW"),
                        deletion_url: String::new(),
                        export_url: String::new(),
                        deactivate_url: String::new(),
                        difficulty: String::new(),
                        deletion_notes: String::new(),
                        decision: Decision::Pending,
                        status: ItemStatus::Open,
                        discovered_at: now.clone(),
                    },
                    catalog,
                ));
            }
        }

        // 2. XposedOrNot public breach analytics (URL-encode email so '+' tags stay intact)
        let analytics_url = url::Url::parse_with_params(
            "https://api.xposedornot.com/v1/breach-analytics",
            &[("email", email)],
        )
        .map(|u| u.to_string())
        .unwrap_or_default();
        let mut got_analytics = false;
        if !analytics_url.is_empty() {
            if let Ok(resp) = client.get(&analytics_url).send().await {
            if resp.status().is_success() {
                if let Ok(data) = resp.json::<XonAnalyticsResponse>().await {
                    if let Some(exp) = data.exposed_breaches {
                        if let Some(details) = exp.breaches_details {
                            got_analytics = true;
                            for d in details {
                                let breach_name = d.breach.unwrap_or_else(|| "Unknown".to_string());
                                let dom = d
                                    .domain
                                    .filter(|s| !s.is_empty())
                                    .unwrap_or_else(|| breach_name.to_lowercase());
                                let date = d.xposed_date.unwrap_or_default();
                                let exposed = d.xposed_data.unwrap_or_default();
                                let url = if dom.contains('.') {
                                    format!("https://{dom}")
                                } else {
                                    String::new()
                                };
                                let id = make_finding_id(&FindingKind::Breach, &dom, email);
                                out.push(enrich_finding(
                                    Finding {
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
                                        discovered_at: now.clone(),
                                    },
                                    catalog,
                                ));
                            }
                        }
                    }
                }
            }
            }
        }

        if !got_analytics {
            let mut check_url = url::Url::parse("https://api.xposedornot.com/v1/check-email/")
                .expect("valid base url");
            if let Ok(mut segs) = check_url.path_segments_mut() {
                segs.pop_if_empty().push(email);
            }
            if let Ok(resp) = client.get(check_url).send().await {
                if resp.status().is_success() {
                    if let Ok(data) = resp.json::<XonCheckResponse>().await {
                        if let Some(lists) = data.breaches {
                            for b in lists.into_iter().flatten() {
                                let dom = b.to_lowercase();
                                let id = make_finding_id(&FindingKind::Breach, &dom, email);
                                out.push(enrich_finding(
                                    Finding {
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
                                        discovered_at: now.clone(),
                                    },
                                    catalog,
                                ));
                            }
                        }
                    }
                }
            }
        }
    }

    out
}
