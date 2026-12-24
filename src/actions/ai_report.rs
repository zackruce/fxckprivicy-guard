use crate::models::{
    AiConfig, BrokerStatus, Confidence, Decision, Finding, FindingKind, ItemStatus, PrivacyVault,
};
use crate::net_guard::{read_bytes_strict, read_text_bounded, MAX_API_JSON_BYTES};
use crate::url_guard::{format_markdown_link, validate_http_url};
use anyhow::Result;
use chrono::Utc;
use reqwest::redirect::Policy;
use reqwest::Client;
use serde::{Deserialize, Serialize};
use std::net::IpAddr;
use std::time::Duration;
use url::{Host, Url};

const AI_MAX_ERROR_BODY_BYTES: usize = 4 * 1024;
const AI_MAX_ERROR_SNIPPET_CHARS: usize = 300;

#[derive(Debug, Clone, Serialize)]
pub struct RiskSummary {
    pub score: u8,
    pub tier: &'static str,
    pub open_total: usize,
    pub high_risk_open: usize,
    pub breaches_open: usize,
    pub nsfw_open: usize,
    pub deleted_count: usize,
    pub triage_done: usize,
    pub triage_total: usize,
    pub brokers_pending: usize,
    pub brokers_emailed: usize,
    pub brokers_deleted: usize,
}

pub fn compute_risk_summary(vault: &PrivacyVault) -> RiskSummary {
    let mut open_total = 0usize;
    let mut high_risk_open = 0usize;
    let mut breaches_open = 0usize;
    let mut nsfw_open = 0usize;
    let mut deleted_count = 0usize;
    let mut triage_done = 0usize;
    let mut triage_total = 0usize;

    for f in &vault.findings {
        if f.confidence == Confidence::FalsePositive {
            continue;
        }
        triage_total += 1;
        if f.decision != Decision::Pending || f.status != ItemStatus::Open {
            triage_done += 1;
        }
        if f.decision == Decision::NotMine
            || f.status == ItemStatus::Deleted
            || f.status == ItemStatus::Ignored
        {
            if f.status == ItemStatus::Deleted {
                deleted_count += 1;
            }
            continue;
        }
        open_total += 1;
        if f.confidence == Confidence::High {
            high_risk_open += 1;
        }
        if f.kind == FindingKind::Breach {
            breaches_open += 1;
        }
        if f.is_nsfw {
            nsfw_open += 1;
        }
    }

    let mut brokers_pending = 0usize;
    let mut brokers_emailed = 0usize;
    let mut brokers_deleted = 0usize;
    for b in vault.broker_records.values() {
        match b.status {
            BrokerStatus::NotSent | BrokerStatus::FormRequired => brokers_pending += 1,
            BrokerStatus::Emailed | BrokerStatus::Escalated => brokers_emailed += 1,
            BrokerStatus::ConfirmedDeleted => brokers_deleted += 1,
        }
    }

    let raw_points = (high_risk_open * 2) + (breaches_open * 4) + (nsfw_open * 8) + (open_total / 3);
    let score = raw_points.min(100) as u8;
    let tier = if score >= 75 {
        "CRITICAL"
    } else if score >= 50 {
        "HIGH"
    } else if score >= 25 {
        "MODERATE"
    } else {
        "LOW"
    };

    RiskSummary {
        score,
        tier,
        open_total,
        high_risk_open,
        breaches_open,
        nsfw_open,
        deleted_count,
        triage_done,
        triage_total,
        brokers_pending,
        brokers_emailed,
        brokers_deleted,
    }
}

/// Neutralizes spreadsheet formula prefixes (`=`, `+`, `-`, `@`, `\t`, `\r` after optional
/// leading spaces) by prepending a single quote `'`, then applies RFC 4180 CSV quoting.
pub fn neutralize_and_escape_csv_cell(cell: &str) -> String {
    let trimmed_spaces = cell.trim_start_matches(' ');
    let needs_prefix = trimmed_spaces
        .chars()
        .next()
        .is_some_and(|c| matches!(c, '=' | '+' | '-' | '@' | '\t' | '\r'));
    let safe = if needs_prefix {
        format!("'{cell}")
    } else {
        cell.to_string()
    };
    if safe.contains(',') || safe.contains('"') || safe.contains('\n') || safe.contains('\r') {
        format!("\"{}\"", safe.replace('"', "\"\""))
    } else {
        safe
    }
}

pub fn render_csv_findings(findings: &[&Finding]) -> String {
    let mut out = String::from(
        "confidence,kind,identifier,platform,domain,url,deletion_url,difficulty,decision,status,discovered_at,metadata\n",
    );
    for f in findings {
        let row = [
            f.confidence.label(),
            f.kind.label(),
            &f.identifier,
            &f.platform,
            &f.domain,
            &f.url,
            &f.deletion_url,
            &f.difficulty,
            f.decision.label(),
            f.status.label(),
            &f.discovered_at,
            &f.metadata,
        ];
        let escaped: Vec<String> = row
            .iter()
            .map(|c| neutralize_and_escape_csv_cell(c))
            .collect();
        out.push_str(&escaped.join(","));
        out.push('\n');
    }
    out
}

pub fn render_json_report(vault: &PrivacyVault) -> String {
    #[derive(Serialize)]
    struct JsonReport<'a> {
        generator: &'static str,
        generated_at: String,
        summary: RiskSummary,
        ai_narrative: &'a str,
        findings: Vec<&'a Finding>,
        broker_records_count: usize,
        archives_count: usize,
    }

    let summary = compute_risk_summary(vault);
    let findings: Vec<&Finding> = vault
        .findings
        .iter()
        .filter(|f| f.confidence != Confidence::FalsePositive)
        .collect();

    let payload = JsonReport {
        generator: "FxckPrivicy Guard",
        generated_at: Utc::now().to_rfc3339(),
        summary,
        ai_narrative: &vault.ai_narrative,
        findings,
        broker_records_count: vault.broker_records.len(),
        archives_count: vault.archives.len(),
    };

    serde_json::to_string_pretty(&payload).unwrap_or_else(|_| "{}".to_string())
}

pub fn render_markdown_report(vault: &PrivacyVault) -> String {
    let risk = compute_risk_summary(vault);
    let mut md = String::new();
    md.push_str("# FxckPrivicy Guard — Personal Privacy & Footprint Report\n\n");
    md.push_str(&format!(
        "- **Exposure Score:** {}/100 ({})\n",
        risk.score, risk.tier
    ));
    md.push_str(&format!(
        "- **Open Items:** {} (High Confidence: {}, Breaches: {}, Adult/Risk: {})\n",
        risk.open_total, risk.high_risk_open, risk.breaches_open, risk.nsfw_open
    ));
    md.push_str(&format!(
        "- **Triage Progress:** {}/{} | **Completed Deletions:** {}\n",
        risk.triage_done, risk.triage_total, risk.deleted_count
    ));
    md.push_str(&format!(
        "- **Data Brokers:** {} emailed, {} deleted, {} pending\n\n",
        risk.brokers_emailed, risk.brokers_deleted, risk.brokers_pending
    ));

    if !vault.ai_narrative.trim().is_empty() {
        md.push_str("## AI Privacy Assessment & Priority Plan\n\n");
        md.push_str(&vault.ai_narrative);
        md.push_str("\n\n");
    }

    md.push_str("## Actionable Findings\n\n");
    md.push_str("| Confidence | Kind | Identifier | Platform | URL | Delete Link | Difficulty | Decision | Status |\n");
    md.push_str("|---|---|---|---|---|---|---|---|---|\n");

    for f in &vault.findings {
        if f.confidence == Confidence::FalsePositive {
            continue;
        }
        let prof = format_markdown_link("Profile", &f.url);
        let del = format_markdown_link("Delete", &f.deletion_url);
        md.push_str(&format!(
            "| {} | {} | `{}` | {} ({}) | {} | {} | {} | {} | {} |\n",
            f.confidence.label(),
            f.kind.label(),
            f.identifier,
            f.platform,
            f.domain,
            prof,
            del,
            f.difficulty,
            f.decision.label(),
            f.status.label()
        ));
    }

    if !vault.archives.is_empty() {
        md.push_str("\n## Connected Personal Data Archives\n\n");
        for a in &vault.archives {
            md.push_str(&format!(
                "### {} ({} items, imported {})\n",
                a.source_name, a.total_items, a.imported_at
            ));
            for (cat, cnt) in a.category_counts.iter().take(12) {
                md.push_str(&format!("- `{cat}`: {cnt} records\n"));
            }
            md.push('\n');
        }
    }

    md
}

pub fn render_html_report(vault: &PrivacyVault) -> String {
    let risk = compute_risk_summary(vault);
    let score_color = if risk.score >= 70 {
        "#f87171"
    } else if risk.score >= 35 {
        "#fbbf24"
    } else {
        "#34d399"
    };

    let mut rows_html = String::new();
    for f in &vault.findings {
        if f.confidence == Confidence::FalsePositive {
            continue;
        }
        let conf_cls = match f.confidence {
            Confidence::High => "badge-high",
            Confidence::Medium => "badge-med",
            _ => "badge-low",
        };
        let del = match validate_http_url(&f.deletion_url) {
            Err(_) => "<span class=\"muted\">-</span>".to_string(),
            Ok(href) => format!(
                "<a class=\"btn-link\" href=\"{}\" target=\"_blank\" rel=\"noopener noreferrer\">Delete</a>",
                html_escape(&href)
            ),
        };
        let prof = match validate_http_url(&f.url) {
            Err(_) => "<span class=\"muted\">-</span>".to_string(),
            Ok(href) => format!(
                "<a class=\"btn-link\" href=\"{}\" target=\"_blank\" rel=\"noopener noreferrer\">Open</a>",
                html_escape(&href)
            ),
        };
        rows_html.push_str(&format!(
            "<tr><td><span class=\"badge {conf_cls}\">{}</span></td><td>{}</td><td><code>{}</code></td><td><strong>{}</strong><div class=\"muted small\">{}</div></td><td>{}</td><td>{}</td><td>{}</td><td>{}</td><td>{}</td></tr>\n",
            f.confidence.label(),
            f.kind.label(),
            html_escape(&f.identifier),
            html_escape(&f.platform),
            html_escape(&f.domain),
            prof,
            del,
            html_escape(&f.difficulty),
            f.decision.label(),
            f.status.label(),
        ));
    }

    let narrative = if vault.ai_narrative.trim().is_empty() {
        generate_offline_ai_summary(vault)
    } else {
        vault.ai_narrative.clone()
    };

    format!(
        r#"<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>FxckPrivicy Guard — Privacy Report</title>
<style>
  :root {{ --bg:#0b0f17; --card:#121826; --border:#1f2a3e; --text:#e6edf3; --muted:#8b98ae; --accent:#2dd4bf; }}
  * {{ box-sizing:border-box; }}
  body {{ font-family: system-ui, -apple-system, Segoe UI, sans-serif; background:var(--bg); color:var(--text); margin:0; padding:28px; line-height:1.5; }}
  .wrap {{ max-width:1240px; margin:0 auto; }}
  header {{ display:flex; justify-content:space-between; align-items:center; flex-wrap:wrap; gap:12px; margin-bottom:20px; }}
  h1 {{ margin:0; font-size:1.5rem; color:var(--accent); letter-spacing:-0.02em; }}
  .muted {{ color:var(--muted); }}
  .small {{ font-size:0.8rem; }}
  .grid {{ display:grid; grid-template-columns:repeat(auto-fit,minmax(200px,1fr)); gap:14px; margin-bottom:18px; }}
  .card {{ background:var(--card); border:1px solid var(--border); border-radius:12px; padding:16px 18px; margin-bottom:16px; }}
  .kpi-val {{ font-size:1.85rem; font-weight:700; margin-top:4px; }}
  .kpi-label {{ font-size:0.78rem; text-transform:uppercase; letter-spacing:0.06em; color:var(--muted); }}
  pre {{ white-space:pre-wrap; font-family:ui-monospace,SFMono-Regular,Consolas,monospace; font-size:0.88rem; margin:0; }}
  .controls {{ display:flex; gap:10px; flex-wrap:wrap; margin-bottom:12px; }}
  input {{ background:#0b0f17; color:var(--text); border:1px solid var(--border); border-radius:8px; padding:8px 12px; min-width:260px; }}
  table {{ width:100%; border-collapse:collapse; font-size:0.9rem; }}
  th, td {{ border-bottom:1px solid var(--border); padding:10px 8px; text-align:left; vertical-align:top; }}
  th {{ color:var(--muted); font-size:0.76rem; text-transform:uppercase; letter-spacing:0.05em; }}
  tr:hover {{ background:rgba(45,212,191,0.04); }}
  a {{ color:var(--accent); text-decoration:none; }}
  a:hover {{ text-decoration:underline; }}
  .badge {{ display:inline-block; padding:2px 8px; border-radius:999px; font-size:0.72rem; font-weight:700; }}
  .badge-high {{ background:rgba(248,113,113,0.16); color:#f87171; border:1px solid rgba(248,113,113,0.35); }}
  .badge-med {{ background:rgba(251,191,36,0.16); color:#fbbf24; border:1px solid rgba(251,191,36,0.35); }}
  .badge-low {{ background:rgba(148,163,184,0.16); color:#cbd5e1; border:1px solid rgba(148,163,184,0.3); }}
  code {{ background:#0b0f17; padding:2px 6px; border-radius:5px; font-size:0.84rem; }}
</style>
</head>
<body>
<div class="wrap">
  <header>
    <div>
      <h1>FxckPrivicy Guard</h1>
      <div class="muted small">Local-First Personal Privacy &amp; Digital Footprint Report</div>
    </div>
    <div class="muted small">Generated locally &bull; Zero telemetry</div>
  </header>

  <div class="grid">
    <div class="card"><div class="kpi-label">Exposure Score</div><div class="kpi-val" style="color:{score_color}">{}/100</div><div class="muted small">Tier: {}</div></div>
    <div class="card"><div class="kpi-label">Open Traces</div><div class="kpi-val">{}</div><div class="muted small">High Confidence: {}</div></div>
    <div class="card"><div class="kpi-label">Breach Exposures</div><div class="kpi-val" style="color:#f87171">{}</div><div class="muted small">Adult/NSFW: {}</div></div>
    <div class="card"><div class="kpi-label">Completed Deletions</div><div class="kpi-val" style="color:#34d399">{}</div><div class="muted small">Triage: {}/{}</div></div>
  </div>

  <div class="card">
    <div class="kpi-label" style="margin-bottom:8px">Priority Action Plan</div>
    <pre>{}</pre>
  </div>

  <div class="card">
    <div class="controls">
      <input id="q" type="search" placeholder="Filter findings by platform, domain, identifier, status..." oninput="filterRows()">
    </div>
    <div style="overflow-x:auto">
      <table id="tbl">
        <thead><tr><th>Confidence</th><th>Type</th><th>Identifier</th><th>Platform</th><th>Trace</th><th>Removal</th><th>Difficulty</th><th>Decision</th><th>Status</th></tr></thead>
        <tbody>{}</tbody>
      </table>
    </div>
  </div>
</div>
<script>
function filterRows() {{
  const q = document.getElementById('q').value.toLowerCase();
  for (const tr of document.querySelectorAll('#tbl tbody tr')) {{
    tr.style.display = tr.innerText.toLowerCase().includes(q) ? '' : 'none';
  }}
}}
</script>
</body>
</html>"#,
        risk.score,
        risk.tier,
        risk.open_total,
        risk.high_risk_open,
        risk.breaches_open,
        risk.nsfw_open,
        risk.deleted_count,
        risk.triage_done,
        risk.triage_total,
        html_escape(&narrative),
        rows_html
    )
}

fn html_escape(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&#39;")
}

#[derive(Serialize)]
struct ChatReq<'a> {
    model: &'a str,
    messages: Vec<ChatMsg<'a>>,
    temperature: f32,
}

#[derive(Serialize)]
struct ChatMsg<'a> {
    role: &'a str,
    content: &'a str,
}

#[derive(Deserialize)]
struct ChatResp {
    choices: Option<Vec<ChatChoice>>,
}

#[derive(Deserialize)]
struct ChatChoice {
    message: Option<ChatChoiceMsg>,
}

#[derive(Deserialize)]
struct ChatChoiceMsg {
    content: Option<String>,
}

pub fn generate_offline_ai_summary(vault: &PrivacyVault) -> String {
    let risk = compute_risk_summary(vault);
    let mut lines = Vec::new();
    lines.push(format!(
        "Exposure Score: {}/100 ({} — {} open items, {} breach exposures, {} completed deletions).",
        risk.score, risk.tier, risk.open_total, risk.breaches_open, risk.deleted_count
    ));
    lines.push("Recommended Priority Order:".to_string());
    lines.push("1. Rotate passwords & enable MFA on any breached services (especially financial/identity/phone leaks).".to_string());
    lines.push("2. Scrub public comments/posts on social platforms (Reddit, Disqus, Discord, X) BEFORE deleting those accounts.".to_string());
    lines.push("3. Close unused adult, niche, or legacy accounts using the matched direct deletion links in Footprint Vault.".to_string());
    lines.push("4. Dispatch GDPR/CCPA/DPDP erasure requests in Data Brokers and submit deleted URLs to search de-indexing tools.".to_string());

    let top_high: Vec<String> = vault
        .findings
        .iter()
        .filter(|f| f.confidence == Confidence::High && f.status == ItemStatus::Open)
        .take(10)
        .map(|f| {
            let del = if f.deletion_url.is_empty() {
                "no direct guide".to_string()
            } else {
                f.deletion_url.clone()
            };
            format!(
                "- [{}] {} ({}) -> {}",
                f.kind.label(),
                f.platform,
                f.identifier,
                del
            )
        })
        .collect();
    if !top_high.is_empty() {
        lines.push("\nTop Immediate Targets:".to_string());
        lines.extend(top_high);
    }
    lines.join("\n")
}

/// Validates a BYO AI endpoint URL:
/// - Accepts `https://` for any valid host.
/// - Accepts `http://` ONLY for loopback hosts (`localhost`, `127.0.0.1`, `[::1]`, or `IpAddr::is_loopback()`).
/// - Rejects non-HTTP schemes, missing hosts, remote `http://`, control chars, and embedded credentials.
pub fn validate_ai_endpoint(raw: &str) -> Result<Url> {
    if raw.chars().any(|c| c.is_control()) {
        anyhow::bail!("AI endpoint URL contains control characters.");
    }
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        anyhow::bail!("AI endpoint URL is empty.");
    }
    let parsed = Url::parse(trimmed).map_err(|e| anyhow::anyhow!("Invalid AI endpoint URL: {e}"))?;
    if !parsed.username().is_empty() || parsed.password().is_some() {
        anyhow::bail!("AI endpoint URL must not contain embedded credentials; use the API Key field instead.");
    }
    let host = parsed
        .host()
        .ok_or_else(|| anyhow::anyhow!("AI endpoint URL is missing a valid host."))?;

    match parsed.scheme() {
        "https" => Ok(parsed),
        "http" => {
            let is_loopback = match host {
                Host::Domain(d) => {
                    let low = d.to_ascii_lowercase();
                    low == "localhost" || low.ends_with(".localhost")
                }
                Host::Ipv4(v4) => IpAddr::V4(v4).is_loopback(),
                Host::Ipv6(v6) => IpAddr::V6(v6).is_loopback(),
            };
            if is_loopback {
                Ok(parsed)
            } else {
                anyhow::bail!(
                    "Remote BYO AI endpoints must use https:// (plain http:// is allowed only for loopback hosts like localhost or 127.0.0.1)."
                )
            }
        }
        other => anyhow::bail!(
            "Unsupported AI endpoint scheme '{other}' (only https:// or loopback http:// is allowed)."
        ),
    }
}

/// Sanitizes control characters/newlines and truncates an error snippet on a valid UTF-8 boundary.
pub fn sanitize_error_snippet(raw: &str, max_chars: usize) -> String {
    let mut cleaned = String::with_capacity(raw.len().min(max_chars));
    let mut prev_space = false;
    let mut count = 0usize;
    let mut truncated = false;

    for ch in raw.chars() {
        let mapped = if ch.is_control() || ch == '\n' || ch == '\r' || ch == '\t' {
            ' '
        } else {
            ch
        };
        if mapped == ' ' {
            if prev_space || cleaned.is_empty() {
                continue;
            }
            prev_space = true;
        } else {
            prev_space = false;
        }
        if count >= max_chars {
            truncated = true;
            break;
        }
        cleaned.push(mapped);
        count += 1;
    }

    let trimmed = cleaned.trim_end();
    if truncated {
        format!("{trimmed}...")
    } else {
        trimmed.to_string()
    }
}

pub async fn generate_byo_ai_narrative(vault: &PrivacyVault, ai: &AiConfig) -> Result<String> {
    if ai.endpoint.trim().is_empty() || ai.model.trim().is_empty() {
        anyhow::bail!("AI endpoint and model are required (or use built-in offline assessment).");
    }
    let validated_url = validate_ai_endpoint(&ai.endpoint)?;

    let risk = compute_risk_summary(vault);
    let digest: Vec<String> = vault
        .findings
        .iter()
        .filter(|f| f.confidence != Confidence::FalsePositive && f.status == ItemStatus::Open)
        .take(60)
        .map(|f| {
            format!(
                "{} | {} | {} | {} | diff={} | {}",
                f.confidence.label(),
                f.kind.label(),
                f.platform,
                f.domain,
                f.difficulty,
                f.metadata.chars().take(80).collect::<String>()
            )
        })
        .collect();

    let prompt = format!(
        "You are FxckPrivicy Guard's privacy analyst. Given this user's local digital footprint summary \
(Exposure Score {}/100, {} open items, {} breaches), write a concise, practical, prioritized cleanup plan \
grouped into Immediate Risks, Scrub Before Delete, Easy Wins, and Data Broker/Search Cleanup:\n\n{}",
        risk.score,
        risk.open_total,
        risk.breaches_open,
        digest.join("\n")
    );

    let client = Client::builder()
        .timeout(Duration::from_secs(60))
        .redirect(Policy::none())
        .build()?;

    let mut req = client.post(validated_url).json(&ChatReq {
        model: ai.model.trim(),
        messages: vec![
            ChatMsg {
                role: "system",
                content: "Be direct, actionable, and concise. Never invent findings not in the input.",
            },
            ChatMsg {
                role: "user",
                content: &prompt,
            },
        ],
        temperature: 0.2,
    });

    if !ai.api_key.trim().is_empty() {
        req = req.bearer_auth(ai.api_key.trim());
    }

    let resp = req.send().await?;
    if resp.status().is_redirection() {
        let code = resp.status();
        anyhow::bail!(
            "AI endpoint returned redirect ({code}); HTTP redirects are disabled for BYO AI endpoints to protect your API key and findings."
        );
    }
    if !resp.status().is_success() {
        let code = resp.status();
        let body = read_text_bounded(resp, AI_MAX_ERROR_BODY_BYTES).await;
        let snippet = sanitize_error_snippet(&body, AI_MAX_ERROR_SNIPPET_CHARS);
        anyhow::bail!("AI endpoint returned {code}: {snippet}");
    }

    let raw_bytes = read_bytes_strict(resp, MAX_API_JSON_BYTES).await?;
    let parsed: ChatResp = serde_json::from_slice(&raw_bytes)?;
    let text = parsed
        .choices
        .and_then(|c| c.into_iter().next())
        .and_then(|c| c.message)
        .and_then(|m| m.content)
        .unwrap_or_else(|| generate_offline_ai_summary(vault));

    Ok(text)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn risk_summary_and_reports_render() {
        let mut vault = PrivacyVault::default();
        vault.findings.push(Finding {
            id: "breach:example.com:user@example.com".into(),
            kind: FindingKind::Breach,
            identifier: "user@example.com".into(),
            platform: "ExampleService".into(),
            domain: "example.com".into(),
            url: "https://example.com".into(),
            sources: vec!["xposedornot".into()],
            metadata: "date=2024".into(),
            confidence: Confidence::High,
            is_nsfw: false,
            deletion_url: "https://example.com/delete".into(),
            export_url: String::new(),
            deactivate_url: String::new(),
            difficulty: "easy".into(),
            deletion_notes: String::new(),
            decision: Decision::Pending,
            status: ItemStatus::Open,
            discovered_at: "2026-12-14".into(),
            last_seen_at: None,
            last_verified_at: None,
            verification_status: None,
        });

        let summary = compute_risk_summary(&vault);
        assert_eq!(summary.open_total, 1);
        assert_eq!(summary.breaches_open, 1);
        assert!(summary.score > 0);

        let md = render_markdown_report(&vault);
        assert!(md.contains("FxckPrivicy Guard"));
        assert!(md.contains("ExampleService"));

        let html = render_html_report(&vault);
        assert!(html.contains("FxckPrivicy Guard"));
        assert!(html.contains("filterRows"));

        // Verify javascript: URLs are stripped from exported HTML links
        vault.findings.push(Finding {
            id: "xss:evil:u".into(),
            kind: FindingKind::WebTrace,
            identifier: "u".into(),
            platform: "Evil".into(),
            domain: "evil.test".into(),
            url: "javascript:alert(1)".into(),
            sources: vec!["test".into()],
            metadata: String::new(),
            confidence: Confidence::Low,
            is_nsfw: false,
            deletion_url: "javascript:alert(2)".into(),
            export_url: String::new(),
            deactivate_url: String::new(),
            difficulty: "unknown".into(),
            deletion_notes: String::new(),
            decision: Decision::Pending,
            status: ItemStatus::Open,
            discovered_at: "2026-12-15".into(),
            last_seen_at: None,
            last_verified_at: None,
            verification_status: None,
        });
        let html_xss = render_html_report(&vault);
        assert!(!html_xss.contains("javascript:alert"));

        let md_xss = render_markdown_report(&vault);
        assert!(!md_xss.contains("javascript:alert"));

        // Verify file:// and malformed URLs are stripped, and valid URLs with parens are escaped
        vault.findings.push(Finding {
            id: "paren:wiki:u".into(),
            kind: FindingKind::WebTrace,
            identifier: "u".into(),
            platform: "Wiki".into(),
            domain: "en.wikipedia.org".into(),
            url: "https://en.wikipedia.org/wiki/User_(test)".into(),
            sources: vec!["test".into()],
            metadata: String::new(),
            confidence: Confidence::Medium,
            is_nsfw: false,
            deletion_url: "file:///etc/passwd".into(),
            export_url: String::new(),
            deactivate_url: String::new(),
            difficulty: "unknown".into(),
            deletion_notes: String::new(),
            decision: Decision::Pending,
            status: ItemStatus::Open,
            discovered_at: "2026-12-22".into(),
            last_seen_at: None,
            last_verified_at: None,
            verification_status: None,
        });
        let md_safe = render_markdown_report(&vault);
        assert!(md_safe.contains("[Profile](https://en.wikipedia.org/wiki/User_%28test%29)"));
        assert!(!md_safe.contains("file:///etc/passwd"));
        let html_safe = render_html_report(&vault);
        assert!(!html_safe.contains("file:///etc/passwd"));

        let json = render_json_report(&vault);
        assert!(json.contains("\"generator\": \"FxckPrivicy Guard\""));
    }

    #[test]
    fn csv_neutralizes_formula_prefixes_with_quotes_and_commas() {
        assert_eq!(neutralize_and_escape_csv_cell("=CMD|' /C calc'!A0"), "'=CMD|' /C calc'!A0");
        assert_eq!(neutralize_and_escape_csv_cell("+1+1"), "'+1+1");
        assert_eq!(neutralize_and_escape_csv_cell("-2+3"), "'-2+3");
        assert_eq!(neutralize_and_escape_csv_cell("@SUM(A1:A2)"), "'@SUM(A1:A2)");
        assert_eq!(neutralize_and_escape_csv_cell("\t=1+1"), "'\t=1+1");
        assert_eq!(neutralize_and_escape_csv_cell("\r=1+1"), "\"'\r=1+1\"");
        assert_eq!(neutralize_and_escape_csv_cell("  =HYPERLINK(\"a\",\"b\")"), "\"'  =HYPERLINK(\"\"a\"\",\"\"b\"\")\"");
        assert_eq!(neutralize_and_escape_csv_cell("https://example.com"), "https://example.com");
    }

    #[test]
    fn validate_ai_endpoint_enforces_https_and_loopback_rules() {
        assert!(validate_ai_endpoint("https://api.openai.com/v1/chat/completions").is_ok());
        assert!(validate_ai_endpoint("http://localhost:11434/v1/chat/completions").is_ok());
        assert!(validate_ai_endpoint("http://LOCALHOST:1234/v1/chat/completions").is_ok());
        assert!(validate_ai_endpoint("http://127.0.0.1:8080/v1/chat/completions").is_ok());
        assert!(validate_ai_endpoint("http://[::1]:11434/v1/chat/completions").is_ok());

        assert!(validate_ai_endpoint("http://api.openai.com/v1/chat/completions").is_err());
        assert!(validate_ai_endpoint("http://10.0.0.5:11434/v1/chat/completions").is_err());
        assert!(validate_ai_endpoint("file:///etc/passwd").is_err());
        assert!(validate_ai_endpoint("https://user:pass@api.openai.com/v1").is_err());
        assert!(validate_ai_endpoint("https://api.openai.com/\r\nx").is_err());
    }

    #[test]
    fn sanitize_error_snippet_bounds_multibyte_utf8_and_newlines() {
        let raw = format!("err\r\nline2\t{}", "é".repeat(400));
        let clean = sanitize_error_snippet(&raw, 300);
        assert!(!clean.contains('\n'));
        assert!(!clean.contains('\r'));
        assert!(clean.ends_with("..."));
        assert!(clean.chars().count() <= 303);
    }

    #[tokio::test]
    async fn byo_ai_client_blocks_redirects_and_truncates_error_bodies() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::net::TcpListener;

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();

        let server = tokio::spawn(async move {
            // 1st request: 302 redirect
            {
                let (mut sock, _) = listener.accept().await.unwrap();
                let mut req_buf = [0u8; 4096];
                let _ = sock.read(&mut req_buf).await;
                let resp = "HTTP/1.1 302 Found\r\nLocation: https://evil.example/steal\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
                let _ = sock.write_all(resp.as_bytes()).await;
            }
            // 2nd request: 500 with huge multiline body
            {
                let (mut sock, _) = listener.accept().await.unwrap();
                let mut req_buf = [0u8; 4096];
                let _ = sock.read(&mut req_buf).await;
                let big_err = format!("BAD\n{}", "X".repeat(10_000));
                let resp = format!(
                    "HTTP/1.1 500 Internal Server Error\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    big_err.len(),
                    big_err
                );
                let _ = sock.write_all(resp.as_bytes()).await;
            }
        });

        let vault = PrivacyVault::default();
        let ai = AiConfig {
            endpoint: format!("http://{addr}/v1/chat/completions"),
            model: "local-test".into(),
            api_key: "sk-secret".into(),
        };

        let err1 = generate_byo_ai_narrative(&vault, &ai).await.unwrap_err();
        assert!(err1.to_string().contains("redirects are disabled"));

        let err2 = generate_byo_ai_narrative(&vault, &ai).await.unwrap_err();
        assert!(err2.to_string().len() < 400);
        assert!(!err2.to_string().contains('\n'));

        server.await.unwrap();
    }

    #[tokio::test]
    async fn byo_ai_client_allows_localhost_and_caps_oversized_response() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::net::TcpListener;

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();

        let server = tokio::spawn(async move {
            let (mut sock, _) = listener.accept().await.unwrap();
            let mut req_buf = [0u8; 4096];
            let _ = sock.read(&mut req_buf).await;
            // Advertise a body larger than MAX_API_JSON_BYTES
            let oversize = MAX_API_JSON_BYTES + 1024;
            let resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {oversize}\r\nConnection: close\r\n\r\n"
            );
            let _ = sock.write_all(resp.as_bytes()).await;
        });

        let vault = PrivacyVault::default();
        let ai = AiConfig {
            endpoint: format!("http://{addr}/v1/chat/completions"),
            model: "local-test".into(),
            api_key: String::new(),
        };
        let err = generate_byo_ai_narrative(&vault, &ai)
            .await
            .expect_err("oversized AI response must be rejected");
        assert!(err.to_string().contains("exceeded limit"));
        server.await.unwrap();
    }
}
