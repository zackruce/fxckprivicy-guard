use crate::catalog::Catalog;
use crate::models::{Confidence, Decision, Finding, FindingKind, ItemStatus, PrivacyVault};
use crate::url_guard::validate_http_url;
use chrono::Utc;
use serde::Deserialize;
use std::collections::HashSet;
use std::fs;
use std::path::{Path, PathBuf};

pub fn default_vault_path() -> PathBuf {
    let local_data = PathBuf::from("data/vault.json");
    if Path::new("data").exists() || Path::new("Cargo.toml").exists() {
        return local_data;
    }
    if let Ok(appdata) = std::env::var("LOCALAPPDATA") {
        return PathBuf::from(appdata)
            .join("FxckPrivicy-Guard")
            .join("vault.json");
    }
    local_data
}

#[derive(Debug, Deserialize)]
struct LegacyTargets {
    #[serde(default)]
    usernames: Vec<String>,
    #[serde(default)]
    emails: Vec<String>,
    #[serde(default)]
    names: Vec<String>,
    #[serde(default)]
    locations: Vec<String>,
}

fn sanitize_url_field(field: &mut String) {
    if !field.is_empty() && validate_http_url(field).is_err() {
        field.clear();
    }
}

pub fn sanitize_finding_urls(f: &mut Finding) {
    sanitize_url_field(&mut f.url);
    sanitize_url_field(&mut f.deletion_url);
    sanitize_url_field(&mut f.export_url);
    sanitize_url_field(&mut f.deactivate_url);
}

pub fn load_or_init_vault(path: &Path, catalog: &Catalog) -> PrivacyVault {
    if path.exists() {
        if let Ok(raw) = fs::read_to_string(path) {
            if let Ok(mut v) = serde_json::from_str::<PrivacyVault>(&raw) {
                for f in &mut v.findings {
                    sanitize_finding_urls(f);
                }
                return v;
            }
        }
    }

    let mut vault = PrivacyVault::default();

    // Only bootstrap from legacy data/ files when using the default local data/vault.json path,
    // so explicit `--vault <custom>` paths always start clean when missing.
    if path == Path::new("data/vault.json") {
        let targets_path = Path::new("data/targets.json");
        if targets_path.exists() {
            if let Ok(raw) = fs::read_to_string(targets_path) {
                if let Ok(t) = serde_json::from_str::<LegacyTargets>(&raw) {
                    vault.identity.usernames = t.usernames;
                    vault.identity.emails = t.emails;
                    vault.identity.full_names = t.names;
                    if let Some(first) = t.locations.first() {
                        vault.identity.country = first.clone();
                    }
                    if t.locations.len() > 1 {
                        vault.identity.state_region = t.locations[1..].join(", ");
                    }
                }
            }
        }

        let csv_path = Path::new("data/accounts_inventory.csv");
        if csv_path.exists() {
            if let Ok(raw) = fs::read_to_string(csv_path) {
                let imported = import_legacy_inventory(&raw, catalog);
                for f in imported {
                    upsert_finding(&mut vault, f);
                }
            }
        }
    }

    vault
}

pub fn save_vault(path: &Path, vault: &PrivacyVault) -> anyhow::Result<()> {
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent)?;
        }
    }
    let json = serde_json::to_string_pretty(vault)?;
    let tmp = path.with_extension(format!("json.{}.tmp", std::process::id()));
    fs::write(&tmp, &json)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(&tmp, fs::Permissions::from_mode(0o600));
    }
    if fs::rename(&tmp, path).is_err() {
        let _ = fs::remove_file(path);
        if let Err(e) = fs::rename(&tmp, path) {
            let _ = fs::remove_file(&tmp);
            return Err(e.into());
        }
    }
    Ok(())
}

pub fn make_finding_id(kind: &FindingKind, domain: &str, identifier: &str) -> String {
    format!(
        "{}:{}:{}",
        kind.label().to_lowercase(),
        domain.to_lowercase(),
        identifier.to_lowercase()
    )
}

pub fn enrich_finding(mut f: Finding, catalog: &Catalog) -> Finding {
    if let Some(g) = catalog.match_guide(&f.domain, &f.platform) {
        if f.deletion_url.is_empty() {
            f.deletion_url = g.delete_url.clone();
        }
        if f.export_url.is_empty() {
            f.export_url = g.export_url.clone();
        }
        if f.deactivate_url.is_empty() {
            f.deactivate_url = g.deactivate_url.clone();
        }
        if f.difficulty.is_empty() || f.difficulty == "unknown" {
            f.difficulty = g.difficulty.clone();
        }
        if f.deletion_notes.is_empty() {
            f.deletion_notes = g.notes.clone();
        }
    }
    if f.difficulty.is_empty() {
        f.difficulty = "unknown".to_string();
    }
    f
}

pub fn upsert_finding(vault: &mut PrivacyVault, incoming: Finding) {
    if let Some(existing) = vault.findings.iter_mut().find(|x| x.id == incoming.id) {
        for s in incoming.sources {
            if !existing.sources.contains(&s) {
                existing.sources.push(s);
            }
        }
        if existing.url.is_empty() && !incoming.url.is_empty() {
            existing.url = incoming.url;
        }
        if existing.metadata.is_empty() && !incoming.metadata.is_empty() {
            existing.metadata = incoming.metadata;
        } else if !incoming.metadata.is_empty()
            && !existing.metadata.contains(&incoming.metadata)
            && existing.metadata.len() < 300
        {
            existing.metadata = format!("{} | {}", existing.metadata, incoming.metadata);
        }
        if incoming.confidence < existing.confidence {
            existing.confidence = incoming.confidence;
        }
        if incoming.is_nsfw {
            existing.is_nsfw = true;
        }
        if existing.deletion_url.is_empty() && !incoming.deletion_url.is_empty() {
            existing.deletion_url = incoming.deletion_url;
        }
    } else {
        vault.findings.push(incoming);
    }
}

fn parse_csv_line(line: &str) -> Vec<String> {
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

fn import_legacy_inventory(raw: &str, catalog: &Catalog) -> Vec<Finding> {
    let mut out = Vec::new();
    let mut seen = HashSet::new();
    let now = Utc::now().format("%Y-%m-%d").to_string();

    for (idx, line) in raw.lines().enumerate() {
        if idx == 0 || line.trim().is_empty() {
            continue;
        }
        let cols = parse_csv_line(line);
        if cols.len() < 11 {
            continue;
        }
        let conf = match cols[0].as_str() {
            "HIGH" => Confidence::High,
            "MEDIUM" => Confidence::Medium,
            _ => Confidence::Low,
        };
        let kind = match cols[1].as_str() {
            "email" => FindingKind::Email,
            "email_breach" => FindingKind::Breach,
            "domain" | "name" => FindingKind::WebTrace,
            _ => FindingKind::Username,
        };
        let identifier = cols[2].clone();
        let platform = cols[3].clone();
        let domain = cols[4].clone();
        let url = cols[5].clone();
        let sources: Vec<String> = cols[6]
            .split(',')
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .collect();
        let difficulty = cols[7].clone();
        let deletion_url = cols[8].clone();
        let deletion_notes = cols[9].clone();
        let metadata = cols[10].clone();

        let id = make_finding_id(&kind, &domain, &identifier);
        if !seen.insert(id.clone()) {
            continue;
        }
        let mut f = enrich_finding(
            Finding {
                id,
                kind,
                identifier,
                platform,
                domain,
                url,
                sources,
                metadata,
                confidence: conf,
                is_nsfw: false,
                deletion_url,
                export_url: String::new(),
                deactivate_url: String::new(),
                difficulty,
                deletion_notes,
                decision: Decision::Pending,
                status: ItemStatus::Open,
                discovered_at: now.clone(),
            },
            catalog,
        );
        sanitize_finding_urls(&mut f);
        out.push(f);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn upsert_deduplicates_and_merges_sources_and_confidence() {
        let mut vault = PrivacyVault::default();
        let id = make_finding_id(&FindingKind::Username, "github.com", "alice");
        upsert_finding(
            &mut vault,
            Finding {
                id: id.clone(),
                kind: FindingKind::Username,
                identifier: "alice".to_string(),
                platform: "GitHub".to_string(),
                domain: "github.com".to_string(),
                url: String::new(),
                sources: vec!["scan_a".to_string()],
                metadata: "initial".to_string(),
                confidence: Confidence::Medium,
                is_nsfw: false,
                deletion_url: String::new(),
                export_url: String::new(),
                deactivate_url: String::new(),
                difficulty: "easy".to_string(),
                deletion_notes: String::new(),
                decision: Decision::Pending,
                status: ItemStatus::Open,
                discovered_at: "2026-12-14".to_string(),
            },
        );
        upsert_finding(
            &mut vault,
            Finding {
                id: id.clone(),
                kind: FindingKind::Username,
                identifier: "alice".to_string(),
                platform: "GitHub".to_string(),
                domain: "github.com".to_string(),
                url: "https://github.com/alice".to_string(),
                sources: vec!["scan_b".to_string()],
                metadata: "verified".to_string(),
                confidence: Confidence::High,
                is_nsfw: false,
                deletion_url: "https://github.com/settings/admin".to_string(),
                export_url: String::new(),
                deactivate_url: String::new(),
                difficulty: "easy".to_string(),
                deletion_notes: String::new(),
                decision: Decision::Pending,
                status: ItemStatus::Open,
                discovered_at: "2026-12-14".to_string(),
            },
        );
        assert_eq!(vault.findings.len(), 1);
        let f = &vault.findings[0];
        assert_eq!(f.confidence, Confidence::High);
        assert_eq!(f.sources.len(), 2);
        assert_eq!(f.url, "https://github.com/alice");
        assert!(!f.deletion_url.is_empty());
    }

    #[test]
    fn custom_vault_path_starts_clean_and_roundtrips() {
        let catalog = Catalog::load().expect("catalog");
        let tmp = std::env::temp_dir().join("fpg_unit_test_vault.json");
        let _ = fs::remove_file(&tmp);

        let mut vault = load_or_init_vault(&tmp, &catalog);
        assert!(vault.findings.is_empty());
        vault.identity.usernames.push("test_user".to_string());
        save_vault(&tmp, &vault).expect("save vault");

        let reloaded = load_or_init_vault(&tmp, &catalog);
        assert_eq!(reloaded.identity.usernames, vec!["test_user"]);
        let _ = fs::remove_file(&tmp);
    }

    #[test]
    fn load_and_csv_import_sanitize_unsafe_url_schemes() {
        let catalog = Catalog::load().expect("catalog");
        let tmp = std::env::temp_dir().join("fpg_unit_test_unsafe_urls.json");
        let _ = fs::remove_file(&tmp);

        let mut vault = PrivacyVault::default();
        vault.findings.push(Finding {
            id: "username:evil.test:alice".into(),
            kind: FindingKind::Username,
            identifier: "alice".into(),
            platform: "Evil".into(),
            domain: "evil.test".into(),
            url: "file:///etc/passwd".into(),
            sources: vec!["test".into()],
            metadata: String::new(),
            confidence: Confidence::High,
            is_nsfw: false,
            deletion_url: "javascript:alert(1)".into(),
            export_url: "cmd:/c calc".into(),
            deactivate_url: "https://evil.test/deactivate".into(),
            difficulty: "easy".into(),
            deletion_notes: String::new(),
            decision: Decision::Pending,
            status: ItemStatus::Open,
            discovered_at: "2026-12-22".into(),
        });
        save_vault(&tmp, &vault).expect("save vault");

        let reloaded = load_or_init_vault(&tmp, &catalog);
        assert_eq!(reloaded.findings.len(), 1);
        let f = &reloaded.findings[0];
        assert!(f.url.is_empty());
        assert!(f.deletion_url.is_empty());
        assert!(f.export_url.is_empty());
        assert_eq!(f.deactivate_url, "https://evil.test/deactivate");
        let _ = fs::remove_file(&tmp);

        let csv = "confidence,kind,identifier,platform,domain,url,sources,difficulty,deletion_url,deletion_notes,metadata\n\
HIGH,username,alice,GoodSite,good.example,https://good.example/alice,osint,easy,file:///C:/calc.exe,note,meta\n\
LOW,username,bob,BadSite,bad.example,javascript:alert(1),osint,hard,https://bad.example/del,note,meta\n";
        let imported = import_legacy_inventory(csv, &catalog);
        assert_eq!(imported.len(), 2);
        assert_eq!(imported[0].url, "https://good.example/alice");
        assert!(imported[0].deletion_url.is_empty());
        assert!(imported[1].url.is_empty());
        assert_eq!(imported[1].deletion_url, "https://bad.example/del");
    }
}
