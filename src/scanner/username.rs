use crate::catalog::{Catalog, SiteProbe};
use crate::models::{
    Confidence, Decision, Finding, FindingKind, ItemStatus, VerificationStatus,
};
use crate::net_guard::{
    percent_encode_url_component, read_text_bounded, ssrf_safe_redirect_policy,
    MAX_PROBE_BODY_BYTES,
};
use crate::url_guard::validate_http_url;
use crate::vault::{enrich_finding, make_finding_id};
use chrono::Utc;
use regex::Regex;
use reqwest::Client;
use std::collections::HashSet;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, OnceLock};
use std::time::Duration;
use tokio::task::JoinSet;

const EXCL_LANGS: &[&str] = &[
    "ru", "cn", "de", "fr", "pl", "cz", "ua", "it", "nl", "es", "pt", "tr", "jp", "kr",
];

const RISK_TAGS: &[&str] = &[
    "porn",
    "nsfw",
    "adult",
    "dating",
    "hacking",
    "torrent",
    "gambling",
    "cybercriminal",
    "in",
];

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ScanPreset {
    QuickTop500,
    StandardTop1500,
    RiskAdultUnderground,
    ForumSweep,
    FullCatalog,
}

impl ScanPreset {
    pub fn label(&self) -> &'static str {
        match self {
            Self::QuickTop500 => "Quick Top 500",
            Self::StandardTop1500 => "Standard Top 1,500",
            Self::RiskAdultUnderground => "Adult / Underground / Risk",
            Self::ForumSweep => "Global Forum Sweep",
            Self::FullCatalog => "Full 27k Catalog",
        }
    }

    pub fn description(&self) -> &'static str {
        match self {
            Self::QuickTop500 => "Fast sweep of the 500 highest-traffic platforms (~15-30s).",
            Self::StandardTop1500 => "Balanced coverage across the top 1,500 popular sites.",
            Self::RiskAdultUnderground => "Targets adult, dating, gambling, torrent & high-risk sites.",
            Self::ForumSweep => "Sweeps up to 3,500 English-language forums & communities.",
            Self::FullCatalog => "Exhaustive scan across all 27,500+ embedded sites.",
        }
    }

    pub fn all() -> &'static [ScanPreset] {
        &[
            ScanPreset::QuickTop500,
            ScanPreset::StandardTop1500,
            ScanPreset::RiskAdultUnderground,
            ScanPreset::ForumSweep,
            ScanPreset::FullCatalog,
        ]
    }
}

#[derive(Debug, Clone)]
pub struct UsernameScanOptions {
    pub preset: ScanPreset,
    pub include_nsfw: bool,
    pub permute_handles: bool,
    pub verify_false_positives: bool,
    pub concurrency: usize,
    pub timeout_secs: u64,
}

impl Default for UsernameScanOptions {
    fn default() -> Self {
        Self {
            preset: ScanPreset::QuickTop500,
            include_nsfw: true,
            permute_handles: false,
            verify_false_positives: true,
            concurrency: 64,
            timeout_secs: 7,
        }
    }
}

pub fn expand_usernames(base: &[String], permute: bool) -> Vec<String> {
    let mut out = Vec::new();
    let mut seen = HashSet::new();
    for raw in base {
        let u = raw.trim();
        if u.is_empty() {
            continue;
        }
        if seen.insert(u.to_lowercase()) {
            out.push(u.to_string());
        }
        if permute && !u.contains('_') && !u.contains('.') && u.len() >= 5 {
            let trimmed = u.trim_end_matches(|c: char| c.is_ascii_digit());
            if trimmed.len() != u.len() && trimmed.len() >= 4 {
                let candidate = format!("{}_{}", trimmed, &u[trimmed.len()..]);
                if seen.insert(candidate.to_lowercase()) {
                    out.push(candidate);
                }
            }
        }
    }
    out
}

fn site_matches_opts(s: &SiteProbe, opts: &UsernameScanOptions) -> bool {
    if !opts.include_nsfw && s.is_nsfw {
        return false;
    }
    match opts.preset {
        ScanPreset::QuickTop500 | ScanPreset::StandardTop1500 | ScanPreset::FullCatalog => true,
        ScanPreset::RiskAdultUnderground => {
            s.is_nsfw || s.tags.iter().any(|t| RISK_TAGS.contains(&t.as_str()))
        }
        ScanPreset::ForumSweep => {
            s.tags.iter().any(|t| t == "forum" || t == "discussion")
                && !s.tags.iter().any(|t| EXCL_LANGS.contains(&t.as_str()))
        }
    }
}

fn preset_limit(preset: ScanPreset) -> usize {
    match preset {
        ScanPreset::QuickTop500 => 500,
        ScanPreset::StandardTop1500 => 1500,
        ScanPreset::ForumSweep => 3500,
        ScanPreset::RiskAdultUnderground | ScanPreset::FullCatalog => usize::MAX,
    }
}

/// Non-allocating count of sites matching `opts` (identical to `select_sites(catalog, opts).len()`).
pub fn count_selected_sites(catalog: &Catalog, opts: &UsernameScanOptions) -> usize {
    catalog
        .sites()
        .iter()
        .filter(|s| site_matches_opts(s, opts))
        .take(preset_limit(opts.preset))
        .count()
}

pub fn select_site_indices(catalog: &Catalog, opts: &UsernameScanOptions) -> Vec<usize> {
    catalog
        .sites()
        .iter()
        .enumerate()
        .filter(|(_, s)| site_matches_opts(s, opts))
        .take(preset_limit(opts.preset))
        .map(|(idx, _)| idx)
        .collect()
}

#[cfg(test)]
pub fn select_sites<'a>(catalog: &'a Catalog, opts: &UsernameScanOptions) -> Vec<&'a SiteProbe> {
    catalog
        .sites()
        .iter()
        .filter(|s| site_matches_opts(s, opts))
        .take(preset_limit(opts.preset))
        .collect()
}

async fn check_single_probe(
    client: &Client,
    site: &SiteProbe,
    username: &str,
) -> Option<(u16, String, String)> {
    let encoded_user = percent_encode_url_component(username);
    let profile_url = site.url_template.replace("{username}", &encoded_user);
    let target_url = site
        .probe_url
        .as_deref()
        .unwrap_or(&site.url_template)
        .replace("{username}", &encoded_user);

    let resp = client.get(&target_url).send().await.ok()?;
    let status = resp.status().as_u16();
    let final_url = resp.url().to_string();

    match site.check_type.as_str() {
        "response_url" => {
            if !(200..400).contains(&status)
                || final_url.contains("404")
                || final_url.contains("login")
            {
                return None;
            }
            let body = read_text_bounded(resp, MAX_PROBE_BODY_BYTES).await;
            Some((status, profile_url, body))
        }
        "message" => {
            if status >= 400 {
                return None;
            }
            let body = read_text_bounded(resp, MAX_PROBE_BODY_BYTES).await;
            let body_low = body.to_lowercase();

            let has_absence = if !site.absence_strs_lower.is_empty() {
                site.absence_strs_lower
                    .iter()
                    .any(|a| body_low.contains(a.as_str()))
            } else {
                site.absence_strs
                    .iter()
                    .any(|a| !a.is_empty() && body_low.contains(&a.to_lowercase()))
            };
            if has_absence {
                return None;
            }

            let matched = if !site.presence_strs_lower.is_empty() {
                site.presence_strs_lower
                    .iter()
                    .any(|p| body_low.contains(p.as_str()))
            } else if !site.presence_strs.is_empty() {
                site.presence_strs
                    .iter()
                    .any(|p| !p.is_empty() && body_low.contains(&p.to_lowercase()))
            } else {
                status == 200
            };

            if matched {
                Some((status, profile_url, body))
            } else {
                None
            }
        }
        _ => {
            if !(200..300).contains(&status) {
                return None;
            }
            let body = read_text_bounded(resp, MAX_PROBE_BODY_BYTES).await;
            Some((status, profile_url, body))
        }
    }
}

fn title_regex() -> &'static Regex {
    static TITLE_RE: OnceLock<Regex> = OnceLock::new();
    TITLE_RE.get_or_init(|| Regex::new(r"(?is)<title[^>]*>(.*?)</title>").expect("valid title regex"))
}

fn extract_title(html: &str) -> Option<String> {
    let cap = title_regex().captures(html)?;
    let raw = cap.get(1)?.as_str().trim();
    let clean: String = raw.split_whitespace().collect::<Vec<_>>().join(" ");
    if clean.is_empty() || clean.len() > 120 {
        None
    } else {
        Some(clean)
    }
}

pub async fn run_username_scan<F>(
    catalog: Arc<Catalog>,
    usernames: Vec<String>,
    opts: UsernameScanOptions,
    cancel: Arc<AtomicBool>,
    mut on_progress: F,
) -> Vec<Finding>
where
    F: FnMut(usize, usize, Option<Finding>) + Send,
{
    let targets = expand_usernames(&usernames, opts.permute_handles);
    let site_indices = select_site_indices(&catalog, &opts);
    let total = targets.len() * site_indices.len();
    if total == 0 {
        return Vec::new();
    }

    let client = Client::builder()
        .user_agent("Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36")
        .timeout(Duration::from_secs(opts.timeout_secs))
        .redirect(ssrf_safe_redirect_policy(5))
        .build()
        .unwrap_or_else(|_| Client::new());

    let max_in_flight = opts.concurrency.max(8);
    let now = Utc::now().format("%Y-%m-%d").to_string();

    let mut join_set: JoinSet<Option<Finding>> = JoinSet::new();
    let mut out = Vec::new();
    let mut done = 0usize;

    'outer: for username in targets {
        for &site_idx in &site_indices {
            if cancel.load(Ordering::Relaxed) {
                break 'outer;
            }
            let site = &catalog.sites()[site_idx];
            if let Some(re) = &site.compiled_regex
                && !re.is_match(&username)
            {
                done += 1;
                on_progress(done, total, None);
                continue;
            }

            while join_set.len() >= max_in_flight {
                if let Some(res) = join_set.join_next().await {
                    done += 1;
                    let item = res.ok().flatten();
                    if let Some(ref f) = item {
                        out.push(f.clone());
                    }
                    on_progress(done, total, item);
                }
                if cancel.load(Ordering::Relaxed) {
                    break 'outer;
                }
            }

            if cancel.load(Ordering::Relaxed) {
                break 'outer;
            }

            let client_c = client.clone();
            let catalog_c = catalog.clone();
            let user_c = username.clone();
            let now_c = now.clone();
            let verify_fp = opts.verify_false_positives;
            let cancel_c = cancel.clone();

            join_set.spawn(async move {
                if cancel_c.load(Ordering::Relaxed) {
                    return None;
                }
                let site = &catalog_c.sites()[site_idx];
                let (_status, profile_url, body) =
                    check_single_probe(&client_c, site, &user_c).await?;

                let mut confidence = if !site.presence_strs.is_empty() {
                    Confidence::High
                } else {
                    Confidence::Medium
                };

                if verify_fp && site.presence_strs.is_empty() && !cancel_c.load(Ordering::Relaxed) {
                    let dummy = "nonexistent_fpg_99281";
                    if let Some((_, _, dummy_body)) =
                        check_single_probe(&client_c, site, dummy).await
                    {
                        let norm1 = body.replace(&user_c, "HANDLE");
                        let norm2 = dummy_body.replace(dummy, "HANDLE");
                        let diff = (norm1.len() as isize - norm2.len() as isize).abs();
                        if norm1 == norm2 || diff < 45 {
                            confidence = Confidence::FalsePositive;
                        }
                    }
                }

                if confidence == Confidence::FalsePositive {
                    return None;
                }

                let meta = extract_title(&body)
                    .map(|t| format!("title={t}"))
                    .unwrap_or_default();
                let id = make_finding_id(&FindingKind::Username, &site.domain, &user_c);
                Some(enrich_finding(
                    Finding {
                        id,
                        kind: FindingKind::Username,
                        identifier: user_c,
                        platform: site.name.clone(),
                        domain: site.domain.clone(),
                        url: profile_url,
                        sources: vec!["rust_osint".to_string()],
                        metadata: meta,
                        confidence,
                        is_nsfw: site.is_nsfw,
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
                    },
                    &catalog_c,
                ))
            });
        }
    }

    if cancel.load(Ordering::Relaxed) {
        join_set.abort_all();
        while let Some(res) = join_set.join_next().await {
            if let Ok(Some(f)) = res {
                done += 1;
                out.push(f.clone());
                on_progress(done, total, Some(f));
            }
        }
    } else {
        while let Some(res) = join_set.join_next().await {
            done += 1;
            let item = res.ok().flatten();
            if let Some(ref f) = item {
                out.push(f.clone());
            }
            on_progress(done, total, item);
        }
    }

    out
}

/// Runs a targeted deletion re-verification probe for a single `Finding`.
/// Reuses `check_single_probe` for matched catalog sites, or falls back to a direct HTTP
/// reachability check on `finding.url`.
pub async fn verify_finding_deletion(
    client: &Client,
    catalog: &Catalog,
    finding: &Finding,
) -> VerificationStatus {
    let domain_low = finding.domain.trim().to_lowercase();
    let plat_low = finding.platform.trim().to_lowercase();

    if finding.kind == FindingKind::Username && !finding.identifier.trim().is_empty() {
        let matched_site = catalog.sites().iter().find(|s| {
            (!domain_low.is_empty() && s.domain.eq_ignore_ascii_case(&domain_low))
                || (!plat_low.is_empty() && s.name.eq_ignore_ascii_case(&plat_low))
        });

        if let Some(site) = matched_site {
            let encoded_user = percent_encode_url_component(&finding.identifier);
            let target_url = site
                .probe_url
                .as_deref()
                .unwrap_or(&site.url_template)
                .replace("{username}", &encoded_user);
            // Distinguish network/5xx errors from confirmed absence
            match client.get(&target_url).send().await {
                Err(_) => return VerificationStatus::ProbeError,
                Ok(resp) if resp.status().is_server_error() => {
                    return VerificationStatus::ProbeError;
                }
                Ok(_) => {}
            }
            return if check_single_probe(client, site, &finding.identifier)
                .await
                .is_some()
            {
                VerificationStatus::StillPresent
            } else {
                VerificationStatus::VerifiedGone
            };
        }
    }

    if let Ok(valid_url) = validate_http_url(&finding.url) {
        match client.get(&valid_url).send().await {
            Ok(resp) => {
                let code = resp.status().as_u16();
                if code == 404 || code == 410 {
                    VerificationStatus::VerifiedGone
                } else if (200..400).contains(&code) {
                    VerificationStatus::StillPresent
                } else {
                    VerificationStatus::ProbeError
                }
            }
            Err(_) => VerificationStatus::ProbeError,
        }
    } else {
        VerificationStatus::ProbeError
    }
}

/// Rate-limited batch deletion re-verification for a list of findings.
pub async fn verify_findings_batch<F>(
    catalog: Arc<Catalog>,
    findings: Vec<Finding>,
    cancel: Arc<AtomicBool>,
    mut on_progress: F,
) -> Vec<(String, VerificationStatus)>
where
    F: FnMut(usize, usize),
{
    let total = findings.len();
    if total == 0 {
        return Vec::new();
    }
    let client = Client::builder()
        .user_agent("Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36")
        .timeout(Duration::from_secs(10))
        .redirect(ssrf_safe_redirect_policy(5))
        .build()
        .unwrap_or_else(|_| Client::new());

    let mut results = Vec::with_capacity(total);
    for (idx, f) in findings.iter().enumerate() {
        if cancel.load(Ordering::Relaxed) {
            break;
        }
        let status = verify_finding_deletion(&client, &catalog, f).await;
        results.push((f.id.clone(), status));
        on_progress(idx + 1, total);
        if idx + 1 < total && !cancel.load(Ordering::Relaxed) {
            tokio::time::sleep(Duration::from_millis(200)).await;
        }
    }
    results
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::AtomicUsize;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    fn mock_site(idx: usize, url_template: String, check_type: &str) -> SiteProbe {
        let mut s = SiteProbe {
            name: format!("Site{idx}"),
            domain: format!("site{idx}.example"),
            url_template,
            probe_url: None,
            check_type: check_type.to_string(),
            presence_strs: Vec::new(),
            absence_strs: Vec::new(),
            tags: Vec::new(),
            is_nsfw: false,
            rank: idx as u64,
            regex_check: None,
            compiled_regex: None,
            presence_strs_lower: Vec::new(),
            absence_strs_lower: Vec::new(),
        };
        s.prepare();
        s
    }

    #[test]
    fn expands_usernames_with_permutation() {
        let expanded = expand_usernames(&["demo2026".into(), "demo2026".into()], true);
        assert_eq!(expanded, vec!["demo2026", "demo_2026"]);
    }

    #[test]
    fn selects_sites_respecting_preset_limits() {
        let cat = Catalog::load().expect("catalog");
        let quick = select_sites(
            &cat,
            &UsernameScanOptions {
                preset: ScanPreset::QuickTop500,
                ..Default::default()
            },
        );
        assert_eq!(quick.len(), 500);
    }

    #[test]
    fn count_selected_sites_matches_select_sites_for_all_presets() {
        let cat = Catalog::load().expect("catalog");
        for &preset in ScanPreset::all() {
            for include_nsfw in [true, false] {
                let opts = UsernameScanOptions {
                    preset,
                    include_nsfw,
                    ..Default::default()
                };
                assert_eq!(
                    count_selected_sites(&cat, &opts),
                    select_sites(&cat, &opts).len(),
                    "mismatch for preset={preset:?} include_nsfw={include_nsfw}"
                );
            }
        }
    }

    #[test]
    fn title_regex_is_precompiled_and_extracts_titles() {
        let ptr1 = title_regex() as *const Regex;
        let ptr2 = title_regex() as *const Regex;
        assert_eq!(ptr1, ptr2);
        assert_eq!(
            extract_title("<html><head><TITLE>  Alice   Profile </TITLE></head></html>"),
            Some("Alice Profile".to_string())
        );
    }

    #[tokio::test]
    async fn run_username_scan_completes_500_sites_without_deadlock_and_streams_progress() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();

        let server = tokio::spawn(async move {
            loop {
                let Ok((mut sock, _)) = listener.accept().await else {
                    break;
                };
                tokio::spawn(async move {
                    let mut buf = [0u8; 1024];
                    let n = sock.read(&mut buf).await.unwrap_or(0);
                    let req = String::from_utf8_lossy(&buf[..n]);
                    let resp = if req.contains("GET /hit/") {
                        "HTTP/1.1 200 OK\r\nContent-Length: 31\r\nConnection: close\r\n\r\n<html><title>Found</title></html>"
                    } else {
                        "HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                    };
                    let _ = sock.write_all(resp.as_bytes()).await;
                });
            }
        });

        let mut sites = Vec::with_capacity(500);
        for i in 0..500 {
            let tpl = if i % 50 == 0 {
                format!("http://{addr}/hit/{{username}}/{i}")
            } else {
                format!("http://{addr}/miss/{{username}}/{i}")
            };
            sites.push(mock_site(i, tpl, "status_code"));
        }
        let catalog = Arc::new(Catalog::from_test_parts(sites, Vec::new()));
        let opts = UsernameScanOptions {
            preset: ScanPreset::QuickTop500,
            concurrency: 64,
            verify_false_positives: false,
            timeout_secs: 5,
            ..Default::default()
        };
        let cancel = Arc::new(AtomicBool::new(false));
        let mut progress_calls = 0usize;
        let mut saw_incremental = false;

        let hits = tokio::time::timeout(
            Duration::from_secs(15),
            run_username_scan(
                catalog,
                vec!["alice".to_string()],
                opts,
                cancel,
                |done, total, _found| {
                    progress_calls += 1;
                    if done < total {
                        saw_incremental = true;
                    }
                },
            ),
        )
        .await
        .expect("500-site scan must not deadlock");

        assert_eq!(progress_calls, 500);
        assert!(saw_incremental, "on_progress should fire before all sites complete");
        assert_eq!(hits.len(), 10);
        server.abort();
    }

    #[tokio::test]
    async fn run_username_scan_stops_promptly_on_cancel() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();

        let server = tokio::spawn(async move {
            loop {
                let Ok((mut sock, _)) = listener.accept().await else {
                    break;
                };
                tokio::spawn(async move {
                    let mut buf = [0u8; 512];
                    let _ = sock.read(&mut buf).await;
                    let resp = "HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
                    let _ = sock.write_all(resp.as_bytes()).await;
                });
            }
        });

        let sites: Vec<SiteProbe> = (0..400)
            .map(|i| mock_site(i, format!("http://{addr}/u/{{username}}/{i}"), "status_code"))
            .collect();
        let catalog = Arc::new(Catalog::from_test_parts(sites, Vec::new()));
        let opts = UsernameScanOptions {
            preset: ScanPreset::QuickTop500,
            concurrency: 8,
            verify_false_positives: false,
            timeout_secs: 5,
            ..Default::default()
        };
        let cancel = Arc::new(AtomicBool::new(false));
        let cancel_cb = cancel.clone();
        let mut callbacks = 0usize;

        let _ = run_username_scan(
            catalog,
            vec!["alice".to_string()],
            opts,
            cancel,
            |done, _total, _| {
                callbacks += 1;
                if done >= 10 {
                    cancel_cb.store(true, Ordering::Relaxed);
                }
            },
        )
        .await;

        assert!(
            callbacks < 400,
            "cancelled scan should stop early instead of processing all 400 sites (got {callbacks})"
        );
        server.abort();
    }

    #[tokio::test]
    async fn check_single_probe_skips_body_on_4xx_and_non_matching_status() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let body_sent = Arc::new(AtomicUsize::new(0));
        let body_sent_srv = body_sent.clone();

        let server = tokio::spawn(async move {
            let (mut sock, _) = listener.accept().await.unwrap();
            let mut buf = [0u8; 1024];
            let _ = sock.read(&mut buf).await;
            // Send 404 headers, then delay before sending body — client should drop without waiting
            let hdr = "HTTP/1.1 404 Not Found\r\nContent-Length: 100000\r\nConnection: close\r\n\r\n";
            let _ = sock.write_all(hdr.as_bytes()).await;
            tokio::time::sleep(Duration::from_millis(300)).await;
            if sock.write_all(&vec![b'Z'; 100_000]).await.is_ok() {
                body_sent_srv.fetch_add(1, Ordering::Relaxed);
            }
        });

        let client = Client::builder()
            .timeout(Duration::from_secs(5))
            .build()
            .unwrap();
        let site = mock_site(0, format!("http://{addr}/{{username}}"), "message");
        let start = std::time::Instant::now();
        let res = check_single_probe(&client, &site, "alice?x=1&y=2").await;
        assert!(res.is_none());
        assert!(
            start.elapsed() < Duration::from_millis(200),
            "check_single_probe should return immediately on 404 without waiting for body"
        );
        server.abort();
    }

    #[tokio::test]
    async fn targeted_deletion_verification_classifies_gone_present_and_error() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();

        let server = tokio::spawn(async move {
            loop {
                let Ok((mut sock, _)) = listener.accept().await else {
                    break;
                };
                tokio::spawn(async move {
                    let mut buf = [0u8; 1024];
                    let n = sock.read(&mut buf).await.unwrap_or(0);
                    let req = String::from_utf8_lossy(&buf[..n]);
                    let resp = if req.contains("/gone/") {
                        "HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                    } else if req.contains("/alive/") {
                        "HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nOK"
                    } else {
                        "HTTP/1.1 500 Internal Server Error\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                    };
                    let _ = sock.write_all(resp.as_bytes()).await;
                });
            }
        });

        let catalog = Catalog::from_test_parts(Vec::new(), Vec::new());
        let client = Client::builder().timeout(Duration::from_secs(5)).build().unwrap();

        let mk = |url: String| Finding {
            id: "test".into(),
            kind: FindingKind::WebTrace,
            identifier: "alice".into(),
            platform: "Test".into(),
            domain: "test.example".into(),
            url,
            sources: vec![],
            metadata: String::new(),
            confidence: Confidence::High,
            is_nsfw: false,
            deletion_url: String::new(),
            export_url: String::new(),
            deactivate_url: String::new(),
            difficulty: String::new(),
            deletion_notes: String::new(),
            decision: Decision::Delete,
            status: ItemStatus::Open,
            discovered_at: "2026-12-22".into(),
            last_seen_at: None,
            last_verified_at: None,
            verification_status: None,
        };

        assert_eq!(
            verify_finding_deletion(&client, &catalog, &mk(format!("http://{addr}/gone/alice"))).await,
            VerificationStatus::VerifiedGone
        );
        assert_eq!(
            verify_finding_deletion(&client, &catalog, &mk(format!("http://{addr}/alive/alice"))).await,
            VerificationStatus::StillPresent
        );
        assert_eq!(
            verify_finding_deletion(&client, &catalog, &mk(format!("http://{addr}/err/alice"))).await,
            VerificationStatus::ProbeError
        );
        server.abort();
    }
}
