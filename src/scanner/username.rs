use crate::catalog::{Catalog, SiteProbe};
use crate::models::{Confidence, Decision, Finding, FindingKind, ItemStatus};
use crate::vault::{enrich_finding, make_finding_id};
use chrono::Utc;
use regex::Regex;
use reqwest::Client;
use std::collections::HashSet;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::Semaphore;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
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

pub fn select_sites<'a>(catalog: &'a Catalog, opts: &UsernameScanOptions) -> Vec<&'a SiteProbe> {
    let excl_langs: HashSet<&str> = [
        "ru", "cn", "de", "fr", "pl", "cz", "ua", "it", "nl", "es", "pt", "tr", "jp", "kr",
    ]
    .into_iter()
    .collect();

    let risk_tags: HashSet<&str> = [
        "porn",
        "nsfw",
        "adult",
        "dating",
        "hacking",
        "torrent",
        "gambling",
        "cybercriminal",
        "in",
    ]
    .into_iter()
    .collect();

    let mut filtered: Vec<&SiteProbe> = catalog
        .sites
        .iter()
        .filter(|s| {
            if !opts.include_nsfw && s.is_nsfw {
                return false;
            }
            match opts.preset {
                ScanPreset::QuickTop500
                | ScanPreset::StandardTop1500
                | ScanPreset::FullCatalog => true,
                ScanPreset::RiskAdultUnderground => {
                    s.is_nsfw || s.tags.iter().any(|t| risk_tags.contains(t.as_str()))
                }
                ScanPreset::ForumSweep => {
                    s.tags.iter().any(|t| t == "forum" || t == "discussion")
                        && !s.tags.iter().any(|t| excl_langs.contains(t.as_str()))
                }
            }
        })
        .collect();

    match opts.preset {
        ScanPreset::QuickTop500 => filtered.truncate(500),
        ScanPreset::StandardTop1500 => filtered.truncate(1500),
        ScanPreset::ForumSweep => filtered.truncate(3500),
        ScanPreset::RiskAdultUnderground | ScanPreset::FullCatalog => {}
    }
    filtered
}

async fn check_single_probe(
    client: &Client,
    site: &SiteProbe,
    username: &str,
) -> Option<(u16, String, String)> {
    let profile_url = site.url_template.replace("{username}", username);
    let target_url = site
        .probe_url
        .as_deref()
        .unwrap_or(&site.url_template)
        .replace("{username}", username);

    let resp = client.get(&target_url).send().await.ok()?;
    let status = resp.status().as_u16();
    let final_url = resp.url().to_string();
    let body = resp.text().await.unwrap_or_default();
    let body_low = body.to_lowercase();

    let matched = match site.check_type.as_str() {
        "response_url" => {
            (200..400).contains(&status) && !final_url.contains("404") && !final_url.contains("login")
        }
        "message" => {
            if status >= 400 {
                false
            } else if site
                .absence_strs
                .iter()
                .any(|a| !a.is_empty() && body_low.contains(&a.to_lowercase()))
            {
                false
            } else if !site.presence_strs.is_empty() {
                site.presence_strs
                    .iter()
                    .any(|p| !p.is_empty() && body_low.contains(&p.to_lowercase()))
            } else {
                status == 200
            }
        }
        _ => (200..300).contains(&status),
    };

    if matched {
        Some((status, profile_url, body))
    } else {
        None
    }
}

fn extract_title(html: &str) -> Option<String> {
    let re = Regex::new(r"(?is)<title[^>]*>(.*?)</title>").ok()?;
    let cap = re.captures(html)?;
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
    let sites = select_sites(&catalog, &opts);
    let total = targets.len() * sites.len();
    if total == 0 {
        return Vec::new();
    }

    let client = Client::builder()
        .user_agent("Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36")
        .timeout(Duration::from_secs(opts.timeout_secs))
        .redirect(reqwest::redirect::Policy::limited(5))
        .build()
        .unwrap_or_else(|_| Client::new());

    let sem = Arc::new(Semaphore::new(opts.concurrency.max(8)));
    let (tx, mut rx) = tokio::sync::mpsc::channel::<Option<Finding>>(256);

    let now = Utc::now().format("%Y-%m-%d").to_string();

    let mut spawned = 0usize;
    'outer: for username in targets {
        for site in &sites {
            if cancel.load(Ordering::Relaxed) {
                break 'outer;
            }
            if let Some(re_str) = &site.regex_check {
                if let Ok(re) = Regex::new(re_str) {
                    if !re.is_match(&username) {
                        let _ = tx.send(None).await;
                        spawned += 1;
                        continue;
                    }
                }
            }

            let permit = sem.clone().acquire_owned().await;
            if cancel.load(Ordering::Relaxed) {
                break 'outer;
            }
            let client_c = client.clone();
            let site_c = (*site).clone();
            let user_c = username.clone();
            let catalog_c = catalog.clone();
            let tx_c = tx.clone();
            let now_c = now.clone();
            let verify_fp = opts.verify_false_positives;
            let cancel_c = cancel.clone();

            spawned += 1;
            tokio::spawn(async move {
                let _permit = permit;
                if cancel_c.load(Ordering::Relaxed) {
                    let _ = tx_c.send(None).await;
                    return;
                }
                let mut found: Option<Finding> = None;
                if let Some((_status, profile_url, body)) =
                    check_single_probe(&client_c, &site_c, &user_c).await
                {
                    let mut confidence = if !site_c.presence_strs.is_empty() {
                        Confidence::High
                    } else {
                        Confidence::Medium
                    };

                    if verify_fp && site_c.presence_strs.is_empty() && !cancel_c.load(Ordering::Relaxed)
                    {
                        let dummy = "nonexistent_fpg_99281";
                        if let Some((_, _, dummy_body)) =
                            check_single_probe(&client_c, &site_c, dummy).await
                        {
                            let norm1 = body.replace(&user_c, "HANDLE");
                            let norm2 = dummy_body.replace(dummy, "HANDLE");
                            let diff = (norm1.len() as isize - norm2.len() as isize).abs();
                            if norm1 == norm2 || diff < 45 {
                                confidence = Confidence::FalsePositive;
                            }
                        }
                    }

                    if confidence != Confidence::FalsePositive {
                        let meta = extract_title(&body)
                            .map(|t| format!("title={t}"))
                            .unwrap_or_default();
                        let id = make_finding_id(
                            &FindingKind::Username,
                            &site_c.domain,
                            &user_c,
                        );
                        let f = enrich_finding(
                            Finding {
                                id,
                                kind: FindingKind::Username,
                                identifier: user_c,
                                platform: site_c.name,
                                domain: site_c.domain,
                                url: profile_url,
                                sources: vec!["rust_osint".to_string()],
                                metadata: meta,
                                confidence,
                                is_nsfw: site_c.is_nsfw,
                                deletion_url: String::new(),
                                export_url: String::new(),
                                deactivate_url: String::new(),
                                difficulty: String::new(),
                                deletion_notes: String::new(),
                                decision: Decision::Pending,
                                status: ItemStatus::Open,
                                discovered_at: now_c,
                            },
                            &catalog_c,
                        );
                        found = Some(f);
                    }
                }
                let _ = tx_c.send(found).await;
            });
        }
    }
    drop(tx);

    let effective_total = if cancel.load(Ordering::Relaxed) {
        spawned.max(1)
    } else {
        total
    };

    let mut out = Vec::new();
    let mut done = 0usize;
    while let Some(item) = rx.recv().await {
        done += 1;
        if let Some(ref f) = item {
            out.push(f.clone());
        }
        on_progress(done, effective_total, item);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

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
}
