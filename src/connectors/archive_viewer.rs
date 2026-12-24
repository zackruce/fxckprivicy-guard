use crate::catalog::{root_domain, Catalog};
use crate::models::{
    ArchiveRow, ArchiveSummary, Confidence, Decision, Finding, FindingKind, ItemStatus,
};
use crate::vault::{enrich_finding, make_finding_id};
use anyhow::{bail, Result};
use chrono::Utc;
use serde_json::Value;
use std::collections::{BTreeMap, HashSet};
use std::fs;
use std::io::Read;
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};

pub const MAX_ARCHIVE_FILE_BYTES: u64 = 25 * 1024 * 1024;

const SECRET_HEADER_TOKENS: &[&str] = &[
    "pass", "pwd", "secret", "token", "totp", "otp", "key", "pin", "recovery", "seed", "note",
];

fn is_secret_header(normalized: &str) -> bool {
    SECRET_HEADER_TOKENS.iter().any(|tok| normalized.contains(tok))
}

/// Zero-dependency RFC 4180 CSV parser supporting embedded `\n`/`\r\n` inside quoted fields,
/// escaped `""` quotes, and returning an error on unclosed quotes.
pub fn parse_csv_records(input: &str) -> Result<Vec<Vec<String>>> {
    let mut records: Vec<Vec<String>> = Vec::new();
    let mut current_row: Vec<String> = Vec::new();
    let mut current_field = String::new();
    let mut in_quotes = false;
    let mut field_started = false;
    let mut chars = input.chars().peekable();

    while let Some(c) = chars.next() {
        if in_quotes {
            match c {
                '"' => {
                    if chars.peek() == Some(&'"') {
                        current_field.push('"');
                        chars.next();
                    } else {
                        in_quotes = false;
                    }
                }
                _ => current_field.push(c),
            }
        } else {
            match c {
                '"' if !field_started => {
                    in_quotes = true;
                    field_started = true;
                }
                ',' => {
                    current_row.push(std::mem::take(&mut current_field));
                    field_started = false;
                }
                '\r' => {
                    if chars.peek() == Some(&'\n') {
                        chars.next();
                    }
                    current_row.push(std::mem::take(&mut current_field));
                    if !(current_row.len() == 1 && current_row[0].trim().is_empty()) {
                        records.push(std::mem::take(&mut current_row));
                    } else {
                        current_row.clear();
                    }
                    field_started = false;
                }
                '\n' => {
                    current_row.push(std::mem::take(&mut current_field));
                    if !(current_row.len() == 1 && current_row[0].trim().is_empty()) {
                        records.push(std::mem::take(&mut current_row));
                    } else {
                        current_row.clear();
                    }
                    field_started = false;
                }
                _ => {
                    current_field.push(c);
                    field_started = true;
                }
            }
        }
    }

    if in_quotes {
        bail!("Malformed CSV: unclosed quoted field");
    }

    if field_started || !current_row.is_empty() {
        current_row.push(current_field);
        if !(current_row.len() == 1 && current_row[0].trim().is_empty()) {
            records.push(current_row);
        }
    }

    Ok(records)
}

fn read_bounded_utf8(path: &Path, max_bytes: u64) -> Result<String> {
    let meta = fs::symlink_metadata(path)?;
    if meta.file_type().is_symlink() {
        bail!("Refusing to read symbolic link: {}", path.display());
    }
    if meta.len() > max_bytes {
        bail!(
            "File '{}' exceeds the {} MiB safety limit ({} bytes).",
            path.display(),
            max_bytes / (1024 * 1024),
            meta.len()
        );
    }
    let file = fs::File::open(path)?;
    let mut buf = Vec::with_capacity((meta.len() as usize).min(1024 * 1024));
    let mut limited = file.take(max_bytes + 1);
    limited.read_to_end(&mut buf)?;
    if buf.len() as u64 > max_bytes {
        bail!(
            "File '{}' exceeded the {} MiB safety limit while reading.",
            path.display(),
            max_bytes / (1024 * 1024)
        );
    }
    String::from_utf8(buf).map_err(|e| anyhow::anyhow!("File is not valid UTF-8: {e}"))
}

/// Imports browser password CSV exports (Chrome/Edge/Firefox/Bitwarden) locally,
/// discarding passwords immediately and turning saved sites into triagable findings.
pub fn import_browser_passwords_csv(path: &Path, catalog: &Catalog) -> Result<Vec<Finding>> {
    let raw_full = read_bounded_utf8(path, MAX_ARCHIVE_FILE_BYTES)?;
    let raw = raw_full.strip_prefix('\u{feff}').unwrap_or(&raw_full);

    let records = parse_csv_records(raw)?;
    let Some(header_row) = records.first() else {
        return Ok(Vec::new());
    };

    let headers: Vec<String> = header_row
        .iter()
        .map(|h| h.trim().trim_start_matches('\u{feff}').to_lowercase())
        .collect();

    let find_non_secret = |allowed: &[&str]| -> Option<usize> {
        headers
            .iter()
            .position(|h| !is_secret_header(h) && allowed.contains(&h.as_str()))
    };

    let url_idx = find_non_secret(&[
        "url",
        "login_uri",
        "origin",
        "website",
        "uri",
        "hostname",
        "site_url",
    ]);
    let Some(url_idx) = url_idx else {
        bail!(
            "CSV header does not contain a recognized non-secret URL column (expected one of: url, login_uri, origin, website, uri, hostname, site_url)."
        );
    };

    let user_idx = find_non_secret(&[
        "username",
        "login_username",
        "user",
        "email",
        "login",
        "account",
        "login_user",
        "user_name",
    ]);
    let name_idx = find_non_secret(&["name", "title", "service", "site"]);

    let mut out = Vec::new();
    let mut seen = HashSet::new();
    let now = Utc::now().format("%Y-%m-%d").to_string();

    for cols in records.iter().skip(1) {
        let url_val = cols.get(url_idx).map(|s| s.trim()).unwrap_or_default();
        if url_val.is_empty() {
            continue;
        }
        let user_val = user_idx
            .and_then(|i| cols.get(i))
            .map(|s| s.trim())
            .unwrap_or_default();
        let title_val = name_idx
            .and_then(|i| cols.get(i))
            .map(|s| s.trim())
            .unwrap_or_default();

        let dom = root_domain(url_val);
        if dom.is_empty() || dom.starts_with("android://") {
            continue;
        }
        let ident = if user_val.is_empty() {
            "saved-login".to_string()
        } else {
            user_val.to_string()
        };
        let id = make_finding_id(&FindingKind::ArchiveAccount, &dom, &ident);
        if !seen.insert(id.clone()) {
            continue;
        }
        let platform = if !title_val.is_empty() && !title_val.starts_with("http") {
            title_val.to_string()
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
                last_seen_at: None,
                last_verified_at: None,
                verification_status: None,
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

/// Connects and inspects a local data export directory or file with cooperative cancellation
/// and progress reporting, skipping symbolic links.
pub fn inspect_data_archive_with_progress<F>(
    path: &Path,
    cancel: &AtomicBool,
    mut on_progress: F,
) -> Result<ArchiveSummary>
where
    F: FnMut(usize, usize),
{
    let meta = fs::symlink_metadata(path)
        .map_err(|_| anyhow::anyhow!("Path does not exist: {}", path.display()))?;
    if meta.file_type().is_symlink() {
        bail!("Refusing to inspect symbolic link: {}", path.display());
    }

    let mut counts: BTreeMap<String, usize> = BTreeMap::new();
    let mut sample_rows: Vec<ArchiveRow> = Vec::new();
    let mut files = Vec::new();

    if meta.file_type().is_file() {
        files.push(path.to_path_buf());
    } else if meta.file_type().is_dir() {
        collect_files(path, 0, cancel, &mut files);
    } else {
        bail!("Unsupported path type: {}", path.display());
    }

    let capped_len = files.len().min(120);
    for (idx, f) in files.iter().take(120).enumerate() {
        if cancel.load(Ordering::Relaxed) {
            bail!("Archive inspection cancelled");
        }
        on_progress(idx + 1, capped_len);

        let Ok(f_meta) = fs::symlink_metadata(f) else {
            continue;
        };
        if f_meta.file_type().is_symlink() || !f_meta.file_type().is_file() {
            continue;
        }
        if f_meta.len() > MAX_ARCHIVE_FILE_BYTES {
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
            if let Ok(raw) = fs::read_to_string(f)
                && let Ok(val) = serde_json::from_str::<Value>(&raw)
            {
                summarize_json_value(&cat, &val, &mut sample_rows, &mut counts);
            }
        } else if ext == "csv"
            && let Ok(raw) = fs::read_to_string(f)
        {
            let cleaned = raw.strip_prefix('\u{feff}').unwrap_or(&raw);
            if let Ok(records) = parse_csv_records(cleaned) {
                let mut row_count = 0usize;
                for cols in records.into_iter().skip(1) {
                    row_count += 1;
                    if sample_rows.len() < 150 && row_count <= 15 {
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
    category_counts.sort_by_key(|a| std::cmp::Reverse(a.1));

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

/// Connects and inspects a local data export directory or file (Meta, Google Takeout,
/// Discord package, or LinkedIn CSVs) to show what companies hold about the user.
pub fn inspect_data_archive(path: &Path) -> Result<ArchiveSummary> {
    let cancel = AtomicBool::new(false);
    inspect_data_archive_with_progress(path, &cancel, |_, _| {})
}

fn collect_files(
    dir: &Path,
    depth: usize,
    cancel: &AtomicBool,
    out: &mut Vec<std::path::PathBuf>,
) {
    if depth > 4 || out.len() > 200 || cancel.load(Ordering::Relaxed) {
        return;
    }
    if let Ok(entries) = fs::read_dir(dir) {
        for entry in entries.flatten() {
            if cancel.load(Ordering::Relaxed) || out.len() > 200 {
                return;
            }
            let Ok(ft) = entry.file_type() else {
                continue;
            };
            if ft.is_symlink() {
                continue;
            }
            let p = entry.path();
            if ft.is_dir() {
                collect_files(&p, depth + 1, cancel, out);
            } else if ft.is_file() {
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
    fn browser_csv_hardening_bom_multiline_layouts_and_secret_denylist() {
        let catalog = Catalog::load().expect("catalog");

        // 1. UTF-8 BOM + url,email,password + quoted multiline notes
        let tmp1 = std::env::temp_dir().join("fpg_test_bom_multiline.csv");
        let csv1 = "\u{feff}url,email,password,notes\r\n\
https://github.com/login,bob@example.com,TOP_SECRET_123,\"line1\r\nhttps://evil.example,fake,LEAKED_PW\"\r\n\
https://reddit.com,bob_handle,ANOTHER_SECRET,\"escaped \"\"quote\"\" note\"\r\n";
        fs::write(&tmp1, csv1).unwrap();
        let res1 = import_browser_passwords_csv(&tmp1, &catalog).unwrap();
        let _ = fs::remove_file(&tmp1);
        assert_eq!(res1.len(), 2);
        assert_eq!(res1[0].identifier, "bob@example.com");
        assert_eq!(res1[1].identifier, "bob_handle");
        let json1 = serde_json::to_string(&res1).unwrap();
        assert!(!json1.contains("TOP_SECRET_123"));
        assert!(!json1.contains("ANOTHER_SECRET"));
        assert!(!json1.contains("LEAKED_PW"));

        // 2. Missing username column: must NOT fall back to column 2 (password!)
        let tmp2 = std::env::temp_dir().join("fpg_test_no_user_col.csv");
        let csv2 = "name,website,password\nExample,https://example.com,PLAINTEXT_PW_NEVER_STORE\n";
        fs::write(&tmp2, csv2).unwrap();
        let res2 = import_browser_passwords_csv(&tmp2, &catalog).unwrap();
        let _ = fs::remove_file(&tmp2);
        assert_eq!(res2.len(), 1);
        assert_eq!(res2[0].identifier, "saved-login");
        assert!(!serde_json::to_string(&res2).unwrap().contains("PLAINTEXT_PW_NEVER_STORE"));

        // 3. website,login,password layout
        let tmp3 = std::env::temp_dir().join("fpg_test_website_login.csv");
        let csv3 = "website,login,password\nhttps://gitlab.com,carol,PW_SECRET\n";
        fs::write(&tmp3, csv3).unwrap();
        let res3 = import_browser_passwords_csv(&tmp3, &catalog).unwrap();
        let _ = fs::remove_file(&tmp3);
        assert_eq!(res3.len(), 1);
        assert_eq!(res3[0].identifier, "carol");
        assert_eq!(res3[0].platform, "gitlab");

        // 4. Secret-named URL/user headers or missing URL column must be rejected
        let tmp4 = std::env::temp_dir().join("fpg_test_missing_url.csv");
        fs::write(&tmp4, "password_url,password,secret\nhttps://a.com,pw,sec\n").unwrap();
        let err4 = import_browser_passwords_csv(&tmp4, &catalog);
        let _ = fs::remove_file(&tmp4);
        assert!(err4.is_err(), "missing non-secret URL column must fail");

        // 5. Unclosed quote rejected cleanly
        assert!(parse_csv_records("url,username\n\"https://a.com,alice").is_err());
    }

    #[test]
    fn browser_csv_rejects_files_over_25_mib() {
        let catalog = Catalog::load().expect("catalog");
        let tmp = std::env::temp_dir().join("fpg_test_oversize.csv");
        let file = fs::File::create(&tmp).unwrap();
        file.set_len(MAX_ARCHIVE_FILE_BYTES + 1024).unwrap();
        drop(file);

        let err = import_browser_passwords_csv(&tmp, &catalog)
            .expect_err("file over 25 MiB must be rejected");
        let _ = fs::remove_file(&tmp);
        assert!(err.to_string().contains("25 MiB"));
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

    #[cfg(unix)]
    #[test]
    fn inspect_data_archive_skips_symlinks() {
        use std::os::unix::fs::symlink;
        let root = std::env::temp_dir().join(format!("fpg_arch_sym_{}", std::process::id()));
        let outside = std::env::temp_dir().join(format!("fpg_arch_out_{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        let _ = fs::remove_dir_all(&outside);
        fs::create_dir_all(&root).unwrap();
        fs::create_dir_all(&outside).unwrap();

        fs::write(
            outside.join("secret.json"),
            r#"{"secrets":[{"title":"OUTSIDE_SECRET"}]}"#,
        )
        .unwrap();
        fs::write(
            root.join("legit.json"),
            r#"{"items":[{"title":"INSIDE_OK"}]}"#,
        )
        .unwrap();
        symlink(outside.join("secret.json"), root.join("link_file.json")).unwrap();
        symlink(&outside, root.join("link_dir")).unwrap();

        let summary = inspect_data_archive(&root).expect("inspect root");
        assert_eq!(summary.total_items, 1);
        assert!(!serde_json::to_string(&summary).unwrap().contains("OUTSIDE_SECRET"));

        // Direct symlink root must be rejected
        let direct_link = root.join("link_file.json");
        assert!(inspect_data_archive(&direct_link).is_err());

        let _ = fs::remove_dir_all(&root);
        let _ = fs::remove_dir_all(&outside);
    }
}
