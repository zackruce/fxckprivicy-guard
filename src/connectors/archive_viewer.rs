use crate::catalog::{root_domain, Catalog};
use crate::models::{ArchiveRow, ArchiveSummary, Confidence, Decision, Finding, FindingKind, ItemStatus};
use crate::vault::{enrich_finding, make_finding_id};
use anyhow::Result;
use chrono::Utc;
use serde_json::Value;
use std::collections::{BTreeMap, HashSet};
use std::fs;
use std::path::Path;

fn parse_csv_row(line: &str) -> Vec<String> {
    let mut cols = Vec::new();
    let mut cur = String::new();
    let mut in_quotes = false;
    let mut chars = line.chars().peekable();
    while let Some(c) = chars.next() {
        match c {
            '"' => {
                if in_quotes && chars.peek() == Some(&'"') {
                    cur.push('"');
                    chars.next();
                } else {
                    in_quotes = !in_quotes;
                }
            }
            ',' if !in_quotes => {
                cols.push(cur.clone());
                cur.clear();
            }
            _ => cur.push(c),
        }
    }
    cols.push(cur);
    cols
}

/// Imports browser password CSV exports (Chrome/Edge/Firefox/Bitwarden) locally,
/// discarding passwords immediately and turning saved sites into triagable findings.
pub fn import_browser_passwords_csv(path: &Path, catalog: &Catalog) -> Result<Vec<Finding>> {
    let raw = fs::read_to_string(path)?;
    let mut lines = raw.lines();
    let header_line = lines.next().unwrap_or_default();
    let headers: Vec<String> = parse_csv_row(header_line)
        .into_iter()
        .map(|h| h.trim().to_lowercase())
        .collect();

    let url_idx = headers
        .iter()
        .position(|h| matches!(h.as_str(), "url" | "login_uri" | "origin" | "website"))
        .unwrap_or(1);
    let user_idx = headers
        .iter()
        .position(|h| matches!(h.as_str(), "username" | "login_username" | "user"))
        .unwrap_or(2);
    let name_idx = headers
        .iter()
        .position(|h| matches!(h.as_str(), "name" | "title"))
        .unwrap_or(0);

    let mut out = Vec::new();
    let mut seen = HashSet::new();
    let now = Utc::now().format("%Y-%m-%d").to_string();

    for line in lines {
        if line.trim().is_empty() {
            continue;
        }
        let cols = parse_csv_row(line);
        let url_val = cols.get(url_idx).cloned().unwrap_or_default();
        let user_val = cols.get(user_idx).cloned().unwrap_or_default();
        let title_val = cols.get(name_idx).cloned().unwrap_or_default();
        if url_val.is_empty() {
            continue;
        }
        let dom = root_domain(&url_val);
        if dom.is_empty() || dom.starts_with("android://") {
            continue;
        }
        let ident = if user_val.is_empty() {
            "saved-login".to_string()
        } else {
            user_val
        };
        let id = make_finding_id(&FindingKind::ArchiveAccount, &dom, &ident);
        if !seen.insert(id.clone()) {
            continue;
        }
        let platform = if !title_val.is_empty() && !title_val.starts_with("http") {
            title_val
        } else {
            dom.split('.').next().unwrap_or(&dom).to_string()
        };

        out.push(enrich_finding(
            Finding {
                id,
                kind: FindingKind::ArchiveAccount,
                identifier: ident,
                platform,
                domain: dom.clone(),
                url: format!("https://{dom}"),
                sources: vec!["browser_export".to_string()],
                metadata: "from saved browser logins (password stripped)".to_string(),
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
    Ok(out)
}

fn summarize_json_value(
    category: &str,
    val: &Value,
    rows: &mut Vec<ArchiveRow>,
    counts: &mut BTreeMap<String, usize>,
) {
    match val {
        Value::Array(arr) => {
            *counts.entry(category.to_string()).or_default() += arr.len();
            for item in arr.iter().take(20) {
                let title = item
                    .get("title")
                    .or_else(|| item.get("name"))
                    .or_else(|| item.get("advertiser_name"))
                    .or_else(|| item.get("header"))
                    .and_then(|v| v.as_str())
                    .unwrap_or(category)
                    .to_string();
                let detail = item
                    .get("content")
                    .or_else(|| item.get("description"))
                    .or_else(|| item.get("url"))
                    .or_else(|| item.get("titleUrl"))
                    .and_then(|v| v.as_str())
                    .map(|s| s.chars().take(120).collect::<String>())
                    .unwrap_or_else(|| {
                        serde_json::to_string(item)
                            .unwrap_or_default()
                            .chars()
                            .take(120)
                            .collect()
                    });
                let ts = item
                    .get("time")
                    .or_else(|| item.get("timestamp"))
                    .or_else(|| item.get("creation_timestamp"))
                    .map(|v| v.to_string())
                    .unwrap_or_default();
                if rows.len() < 150 {
                    rows.push(ArchiveRow {
                        category: category.to_string(),
                        title,
                        detail,
                        timestamp: ts,
                    });
                }
            }
        }
        Value::Object(map) => {
            for (k, v) in map {
                if v.is_array() {
                    summarize_json_value(k, v, rows, counts);
                }
            }
        }
        _ => {}
    }
}

/// Connects and inspects a local data export directory or file (Meta, Google Takeout,
/// Discord package, or LinkedIn CSVs) to show what companies hold about the user.
pub fn inspect_data_archive(path: &Path) -> Result<ArchiveSummary> {
    let mut counts: BTreeMap<String, usize> = BTreeMap::new();
    let mut sample_rows: Vec<ArchiveRow> = Vec::new();
    let mut files = Vec::new();

    if path.is_file() {
        files.push(path.to_path_buf());
    } else if path.is_dir() {
        collect_files(path, 0, &mut files);
    } else {
        anyhow::bail!("Path does not exist: {}", path.display());
    }

    const MAX_ARCHIVE_FILE_BYTES: u64 = 25 * 1024 * 1024;
    for f in files.iter().take(120) {
        if fs::metadata(f).map(|m| m.len()).unwrap_or(0) > MAX_ARCHIVE_FILE_BYTES {
            continue;
        }
        let ext = f
            .extension()
            .and_then(|e| e.to_str())
            .unwrap_or("")
            .to_lowercase();
        let cat = f
            .file_stem()
            .and_then(|s| s.to_str())
            .unwrap_or("data")
            .to_string();

        if ext == "json" {
            if let Ok(raw) = fs::read_to_string(f) {
                if let Ok(val) = serde_json::from_str::<Value>(&raw) {
                    summarize_json_value(&cat, &val, &mut sample_rows, &mut counts);
                }
            }
        } else if ext == "csv" {
            if let Ok(raw) = fs::read_to_string(f) {
                let mut lines = raw.lines();
                let _header = lines.next();
                let mut row_count = 0usize;
                for line in lines {
                    if line.trim().is_empty() {
                        continue;
                    }
                    row_count += 1;
                    if sample_rows.len() < 150 && row_count <= 15 {
                        let cols = parse_csv_row(line);
                        sample_rows.push(ArchiveRow {
                            category: cat.clone(),
                            title: cols.first().cloned().unwrap_or_default(),
                            detail: cols
                                .get(1..)
                                .map(|c| c.join(" | "))
                                .unwrap_or_default()
                                .chars()
                                .take(120)
                                .collect(),
                            timestamp: String::new(),
                        });
                    }
                }
                *counts.entry(cat).or_default() += row_count;
            }
        }
    }

    let total_items: usize = counts.values().sum();
    let mut category_counts: Vec<(String, usize)> = counts.into_iter().collect();
    category_counts.sort_by(|a, b| b.1.cmp(&a.1));

    Ok(ArchiveSummary {
        source_name: path
            .file_name()
            .and_then(|s| s.to_str())
            .unwrap_or("Personal Data Archive")
            .to_string(),
        source_path: path.display().to_string(),
        imported_at: Utc::now().format("%Y-%m-%d %H:%M UTC").to_string(),
        total_items,
        category_counts,
        sample_rows,
    })
}

fn collect_files(dir: &Path, depth: usize, out: &mut Vec<std::path::PathBuf>) {
    if depth > 4 || out.len() > 200 {
        return;
    }
    if let Ok(entries) = fs::read_dir(dir) {
        for entry in entries.flatten() {
            let p = entry.path();
            if p.is_dir() {
                collect_files(&p, depth + 1, out);
            } else if p.is_file() {
                out.push(p);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn browser_csv_import_strips_passwords_and_enriches_guides() {
        let catalog = Catalog::load().expect("catalog");
        let tmp = std::env::temp_dir().join("fpg_test_passwords.csv");
        let csv = "name,url,username,password\nGitHub,https://github.com/login,alice@example.com,SUPER_SECRET_PW_999\n";
        fs::write(&tmp, csv).expect("write csv");

        let findings = import_browser_passwords_csv(&tmp, &catalog).expect("import csv");
        let _ = fs::remove_file(&tmp);

        assert_eq!(findings.len(), 1);
        let f = &findings[0];
        assert_eq!(f.domain, "github.com");
        assert_eq!(f.identifier, "alice@example.com");
        let serialized = serde_json::to_string(f).unwrap();
        assert!(!serialized.contains("SUPER_SECRET_PW_999"));
        assert!(!f.deletion_url.is_empty());
    }

    #[test]
    fn inspect_data_archive_reads_json_records() {
        let tmp = std::env::temp_dir().join("fpg_test_takeout.json");
        let payload = r#"{"advertisers":[{"advertiser_name":"Acme Ads","timestamp":"2026-01-01"},{"advertiser_name":"Beta Corp","timestamp":"2026-01-02"}]}"#;
        fs::write(&tmp, payload).expect("write json");

        let summary = inspect_data_archive(&tmp).expect("inspect archive");
        let _ = fs::remove_file(&tmp);

        assert_eq!(summary.total_items, 2);
        assert_eq!(summary.category_counts[0], ("advertisers".to_string(), 2));
        assert_eq!(summary.sample_rows.len(), 2);
    }
}
