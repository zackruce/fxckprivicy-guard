use crate::actions::ai_report::compute_risk_summary;
use crate::catalog::{root_domain, Catalog};
use crate::fs_safe::write_private_atomic;
use crate::models::{
    Confidence, Decision, Finding, FindingKind, ItemStatus, PrivacyVault, ScanDelta, ScanSnapshot,
    VerificationStatus,
};
use crate::url_guard::validate_http_url;
use chrono::Utc;
use serde::Deserialize;
use std::collections::{HashMap, HashSet};
use std::fs;
use std::path::{Path, PathBuf};

const MAX_SCAN_HISTORY: usize = 200;

pub enum VaultLoadOutcome {
    Loaded(PrivacyVault),
    CreatedNew(PrivacyVault),
    RecoveredFromCorrupt {
        vault: PrivacyVault,
        backup_path: PathBuf,
        error: String,
    },
}

impl VaultLoadOutcome {
    pub fn into_parts(self) -> (PrivacyVault, Option<(PathBuf, String)>) {
        match self {
            Self::Loaded(v) | Self::CreatedNew(v) => (v, None),
            Self::RecoveredFromCorrupt {
                vault,
                backup_path,
                error,
            } => (vault, Some((backup_path, error))),
        }
    }
}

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

fn quarantine_corrupt_vault(path: &Path) -> anyhow::Result<PathBuf> {
    let ts = Utc::now().timestamp();
    let base_name = path
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("vault.json");
    let parent = path.parent().unwrap_or_else(|| Path::new("."));
    let mut candidate = parent.join(format!("{base_name}.corrupt.{ts}.bak"));
    let mut suffix = 1u32;
    while candidate.exists() {
        candidate = parent.join(format!("{base_name}.corrupt.{ts}.{suffix}.bak"));
        suffix += 1;
    }
    fs::rename(path, &candidate)?;
    Ok(candidate)
}

/// Loads `PrivacyVault` from `path`. If `path` exists but cannot be read or parsed as JSON,
/// quarantines the corrupt file into `vault.json.corrupt.<unix_ts>.bak` instead of silently
/// overwriting it on the next save.
pub fn load_vault(path: &Path, catalog: &Catalog) -> anyhow::Result<VaultLoadOutcome> {
    if path.exists() {
        let parse_res = fs::read_to_string(path)
            .map_err(|e| format!("I/O read error: {e}"))
            .and_then(|raw| {
                serde_json::from_str::<PrivacyVault>(&raw)
                    .map_err(|e| format!("JSON parse error: {e}"))
            });

        match parse_res {
            Ok(mut v) => {
                for f in &mut v.findings {
                    sanitize_finding_urls(f);
                }
                return Ok(VaultLoadOutcome::Loaded(v));
            }
            Err(error) => {
                let backup_path = quarantine_corrupt_vault(path)?;
                return Ok(VaultLoadOutcome::RecoveredFromCorrupt {
                    vault: PrivacyVault::default(),
                    backup_path,
                    error,
                });
            }
        }
    }

    let mut vault = PrivacyVault::default();

    // Only bootstrap from legacy data/ files when using the default local data/vault.json path,
    // so explicit `--vault <custom>` paths always start clean when missing.
    if path == Path::new("data/vault.json") {
        let targets_path = Path::new("data/targets.json");
        if targets_path.exists()
            && let Ok(raw) = fs::read_to_string(targets_path)
            && let Ok(t) = serde_json::from_str::<LegacyTargets>(&raw)
        {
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

        let csv_path = Path::new("data/accounts_inventory.csv");
        if csv_path.exists()
            && let Ok(raw) = fs::read_to_string(csv_path)
        {
            let imported = import_legacy_inventory(&raw, catalog);
            upsert_findings_batch(&mut vault, imported);
        }
    }

    Ok(VaultLoadOutcome::CreatedNew(vault))
}

#[cfg(test)]
pub fn load_or_init_vault(path: &Path, catalog: &Catalog) -> PrivacyVault {
    load_vault(path, catalog)
        .map(|o| o.into_parts().0)
        .unwrap_or_default()
}

pub fn save_vault(path: &Path, vault: &PrivacyVault) -> anyhow::Result<()> {
    let json = serde_json::to_string_pretty(vault)?;
    write_private_atomic(path, json.as_bytes())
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

fn merge_into_existing(existing: &mut Finding, incoming: Finding, now: chrono::DateTime<Utc>) {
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
    if existing.export_url.is_empty() && !incoming.export_url.is_empty() {
        existing.export_url = incoming.export_url;
    }
    if existing.deactivate_url.is_empty() && !incoming.deactivate_url.is_empty() {
        existing.deactivate_url = incoming.deactivate_url;
    }
    if (existing.difficulty.is_empty() || existing.difficulty == "unknown")
        && !incoming.difficulty.is_empty()
    {
        existing.difficulty = incoming.difficulty;
    }
    if existing.deletion_notes.is_empty() && !incoming.deletion_notes.is_empty() {
        existing.deletion_notes = incoming.deletion_notes;
    }
    existing.last_seen_at = Some(now);
}

pub fn upsert_finding(vault: &mut PrivacyVault, mut incoming: Finding) {
    let now = Utc::now();
    sanitize_finding_urls(&mut incoming);
    if let Some(existing) = vault.findings.iter_mut().find(|x| x.id == incoming.id) {
        merge_into_existing(existing, incoming, now);
    } else {
        if incoming.last_seen_at.is_none() {
            incoming.last_seen_at = Some(now);
        }
        vault.findings.push(incoming);
    }
}

/// Linear-time batch merge using a hash index over existing finding IDs.
/// Returns the number of newly inserted findings.
pub fn upsert_findings_batch(vault: &mut PrivacyVault, incoming: Vec<Finding>) -> usize {
    if incoming.is_empty() {
        return 0;
    }
    let now = Utc::now();
    let mut index: HashMap<String, usize> = HashMap::with_capacity(vault.findings.len());
    for (i, f) in vault.findings.iter().enumerate() {
        index.insert(f.id.clone(), i);
    }
    let mut inserted = 0usize;
    for mut item in incoming {
        sanitize_finding_urls(&mut item);
        if let Some(&idx) = index.get(&item.id) {
            merge_into_existing(&mut vault.findings[idx], item, now);
        } else {
            if item.last_seen_at.is_none() {
                item.last_seen_at = Some(now);
            }
            let idx = vault.findings.len();
            index.insert(item.id.clone(), idx);
            vault.findings.push(item);
            inserted += 1;
        }
    }
    inserted
}

/// Applies a targeted deletion verification result to a finding without blindly clobbering
/// manual user triage status.
pub fn apply_verification_result(finding: &mut Finding, outcome: VerificationStatus) {
    let now = Utc::now();
    finding.last_verified_at = Some(now);
    finding.verification_status = Some(outcome.clone());
    match outcome {
        VerificationStatus::VerifiedGone => {
            if finding.status == ItemStatus::Open && finding.decision == Decision::Delete {
                finding.status = ItemStatus::Deleted;
            }
        }
        VerificationStatus::StillPresent => {
            finding.last_seen_at = Some(now);
        }
        VerificationStatus::ProbeError => {}
    }
}

/// Creates, enriches, and upserts a manual finding into the vault.
#[allow(clippy::too_many_arguments)]
pub fn add_manual_finding(
    vault: &mut PrivacyVault,
    catalog: &Catalog,
    kind: FindingKind,
    identifier: &str,
    platform: &str,
    url: &str,
    metadata: &str,
    is_nsfw: bool,
) -> anyhow::Result<Finding> {
    let ident = identifier.trim();
    let plat = platform.trim();
    let raw_url = url.trim();
    if ident.is_empty() || (plat.is_empty() && raw_url.is_empty()) {
        anyhow::bail!("Identifier and either platform or URL are required.");
    }
    let domain = if !raw_url.is_empty() {
        root_domain(raw_url)
    } else {
        plat.to_lowercase().replace(' ', "")
    };
    let final_platform = if !plat.is_empty() {
        plat.to_string()
    } else {
        domain.split('.').next().unwrap_or(&domain).to_string()
    };
    let id = make_finding_id(&kind, &domain, ident);
    let now = Utc::now();
    let mut finding = enrich_finding(
        Finding {
            id,
            kind,
            identifier: ident.to_string(),
            platform: final_platform,
            domain,
            url: raw_url.to_string(),
            sources: vec!["manual".to_string()],
            metadata: metadata.trim().to_string(),
            confidence: Confidence::High,
            is_nsfw,
            deletion_url: String::new(),
            export_url: String::new(),
            deactivate_url: String::new(),
            difficulty: String::new(),
            deletion_notes: String::new(),
            decision: Decision::Pending,
            status: ItemStatus::Open,
            discovered_at: now.format("%Y-%m-%d").to_string(),
            last_seen_at: Some(now),
            last_verified_at: None,
            verification_status: None,
        },
        catalog,
    );
    sanitize_finding_urls(&mut finding);
    let cloned = finding.clone();
    upsert_finding(vault, finding);
    Ok(cloned)
}

pub fn delete_finding_by_id(vault: &mut PrivacyVault, id: &str) -> bool {
    let before = vault.findings.len();
    vault.findings.retain(|f| f.id != id);
    vault.findings.len() < before
}

/// Records a point-in-time scan snapshot in `vault.scan_history` (capped at 200 entries).
pub fn record_scan_snapshot(vault: &mut PrivacyVault) {
    let risk = compute_risk_summary(vault);
    let mut finding_ids: Vec<String> = vault
        .findings
        .iter()
        .filter(|f| {
            f.confidence != Confidence::FalsePositive
                && f.decision != Decision::NotMine
                && f.status != ItemStatus::Deleted
                && f.status != ItemStatus::Ignored
        })
        .map(|f| f.id.clone())
        .collect();
    finding_ids.sort();
    finding_ids.dedup();

    let mut deleted_ids: Vec<String> = vault
        .findings
        .iter()
        .filter(|f| {
            f.status == ItemStatus::Deleted
                || f.verification_status == Some(VerificationStatus::VerifiedGone)
        })
        .map(|f| f.id.clone())
        .collect();
    deleted_ids.sort();
    deleted_ids.dedup();

    vault.scan_history.push(ScanSnapshot {
        timestamp: Utc::now(),
        overall_score: risk.score,
        finding_count: finding_ids.len(),
        active_broker_count: risk.brokers_emailed + risk.brokers_pending,
        finding_ids,
        deleted_ids,
    });

    if vault.scan_history.len() > MAX_SCAN_HISTORY {
        let excess = vault.scan_history.len() - MAX_SCAN_HISTORY;
        vault.scan_history.drain(..excess);
    }
}

/// Computes the delta between an earlier snapshot (defaults to second-most-recent)
/// and the most recent snapshot in `vault.scan_history`.
pub fn compute_delta(vault: &PrivacyVault, from_index: Option<usize>) -> Option<ScanDelta> {
    if vault.scan_history.len() < 2 {
        return None;
    }
    let to_idx = vault.scan_history.len() - 1;
    let from_idx = from_index.unwrap_or(to_idx - 1);
    if from_idx >= to_idx {
        return None;
    }

    let from_snap = &vault.scan_history[from_idx];
    let to_snap = &vault.scan_history[to_idx];

    let from_set: HashSet<&str> = from_snap.finding_ids.iter().map(String::as_str).collect();
    let to_set: HashSet<&str> = to_snap.finding_ids.iter().map(String::as_str).collect();

    // Collect all IDs that were ever marked deleted in snapshots up to and including `from_idx`
    let mut previously_deleted: HashSet<&str> = HashSet::new();
    for snap in &vault.scan_history[..=from_idx] {
        for id in &snap.deleted_ids {
            previously_deleted.insert(id.as_str());
        }
    }

    let mut new = Vec::new();
    let mut reappeared_after_deletion = Vec::new();
    for id in &to_snap.finding_ids {
        if !from_set.contains(id.as_str()) {
            if previously_deleted.contains(id.as_str()) {
                reappeared_after_deletion.push(id.clone());
            } else {
                new.push(id.clone());
            }
        }
    }

    let mut resolved = Vec::new();
    for id in &from_snap.finding_ids {
        if !to_set.contains(id.as_str()) {
            resolved.push(id.clone());
        }
    }

    new.sort();
    resolved.sort();
    reappeared_after_deletion.sort();

    Some(ScanDelta {
        from_timestamp: from_snap.timestamp,
        to_timestamp: to_snap.timestamp,
        from_score: from_snap.overall_score,
        to_score: to_snap.overall_score,
        score_delta: to_snap.overall_score as i16 - from_snap.overall_score as i16,
        new,
        resolved,
        reappeared_after_deletion,
    })
}

pub fn compute_latest_delta(vault: &PrivacyVault) -> Option<ScanDelta> {
    compute_delta(vault, None)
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
                last_seen_at: None,
                last_verified_at: None,
                verification_status: None,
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

    fn mk_finding(id: &str, platform: &str, domain: &str) -> Finding {
        Finding {
            id: id.into(),
            kind: FindingKind::Username,
            identifier: "alice".into(),
            platform: platform.into(),
            domain: domain.into(),
            url: format!("https://{domain}/alice"),
            sources: vec!["scan_a".into()],
            metadata: "initial".into(),
            confidence: Confidence::Medium,
            is_nsfw: false,
            deletion_url: String::new(),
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
        }
    }

    #[test]
    fn upsert_deduplicates_and_merges_sources_and_confidence() {
        let mut vault = PrivacyVault::default();
        let id = make_finding_id(&FindingKind::Username, "github.com", "alice");
        let mut first = mk_finding(&id, "GitHub", "github.com");
        first.url.clear();
        upsert_finding(&mut vault, first);

        let mut second = mk_finding(&id, "GitHub", "github.com");
        second.sources = vec!["scan_b".into()];
        second.metadata = "verified".into();
        second.confidence = Confidence::High;
        second.deletion_url = "https://github.com/settings/admin".into();
        upsert_finding(&mut vault, second);

        assert_eq!(vault.findings.len(), 1);
        let f = &vault.findings[0];
        assert_eq!(f.confidence, Confidence::High);
        assert_eq!(f.sources.len(), 2);
        assert_eq!(f.url, "https://github.com/alice");
        assert!(!f.deletion_url.is_empty());
        assert!(f.last_seen_at.is_some());
    }

    #[test]
    fn batch_merge_matches_upsert_semantics() {
        let mut v1 = PrivacyVault::default();
        let mut v2 = PrivacyVault::default();
        let f1 = mk_finding("username:a.example:alice", "A", "a.example");
        let mut f1_dup = mk_finding("username:a.example:alice", "A", "a.example");
        f1_dup.sources = vec!["scan_b".into()];
        f1_dup.confidence = Confidence::High;
        f1_dup.metadata = "extra".into();
        let f2 = mk_finding("username:b.example:alice", "B", "b.example");

        for f in [f1.clone(), f1_dup.clone(), f2.clone()] {
            upsert_finding(&mut v1, f);
        }
        let inserted = upsert_findings_batch(&mut v2, vec![f1, f1_dup, f2]);
        assert_eq!(inserted, 2);
        assert_eq!(v1.findings.len(), v2.findings.len());
        assert_eq!(v1.findings[0].sources, v2.findings[0].sources);
        assert_eq!(v1.findings[0].confidence, v2.findings[0].confidence);
        assert_eq!(v1.findings[0].metadata, v2.findings[0].metadata);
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
    fn corrupt_vault_is_quarantined_instead_of_silently_wiped() {
        let catalog = Catalog::load().expect("catalog");
        let dir = std::env::temp_dir().join(format!("fpg_corrupt_test_{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let path = dir.join("vault.json");
        fs::write(&path, "{ truncated json").unwrap();

        let outcome = load_vault(&path, &catalog).expect("load should recover");
        match outcome {
            VaultLoadOutcome::RecoveredFromCorrupt {
                vault,
                backup_path,
                error,
            } => {
                assert!(vault.findings.is_empty());
                assert!(backup_path.exists(), "backup file must exist");
                assert_eq!(fs::read_to_string(&backup_path).unwrap(), "{ truncated json");
                assert!(!error.is_empty());
            }
            _ => panic!("expected RecoveredFromCorrupt"),
        }

        // Saving fresh vault must not overwrite the backup
        save_vault(&path, &PrivacyVault::default()).unwrap();
        assert!(path.exists());
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn legacy_vault_without_scan_history_or_verification_deserializes() {
        let legacy_json = r#"{
            "identity": {"usernames": ["alice"]},
            "findings": [{
                "id": "username:github.com:alice",
                "kind": "Username",
                "identifier": "alice",
                "platform": "GitHub",
                "domain": "github.com",
                "url": "https://github.com/alice",
                "confidence": "High",
                "decision": "Pending",
                "status": "Open"
            }]
        }"#;
        let v: PrivacyVault = serde_json::from_str(legacy_json).expect("legacy vault");
        assert!(v.scan_history.is_empty());
        assert_eq!(v.findings.len(), 1);
        assert!(v.findings[0].last_seen_at.is_none());
        assert!(v.findings[0].last_verified_at.is_none());
        assert!(v.findings[0].verification_status.is_none());
    }

    #[test]
    fn scan_snapshots_compute_new_resolved_and_reappeared_deltas() {
        let mut vault = PrivacyVault::default();
        vault.findings.push(mk_finding("id:a", "A", "a.example"));
        vault.findings.push(mk_finding("id:b", "B", "b.example"));
        record_scan_snapshot(&mut vault);

        // Mark id:b deleted, add id:c
        vault.findings[1].status = ItemStatus::Deleted;
        vault.findings.push(mk_finding("id:c", "C", "c.example"));
        record_scan_snapshot(&mut vault);

        let d1 = compute_latest_delta(&vault).expect("delta 1");
        assert_eq!(d1.new, vec!["id:c"]);
        assert_eq!(d1.resolved, vec!["id:b"]);
        assert!(d1.reappeared_after_deletion.is_empty());

        // id:b reappears as Open!
        vault.findings[1].status = ItemStatus::Open;
        record_scan_snapshot(&mut vault);

        let d2 = compute_latest_delta(&vault).expect("delta 2");
        assert!(d2.new.is_empty());
        assert!(d2.resolved.is_empty());
        assert_eq!(d2.reappeared_after_deletion, vec!["id:b"]);
    }

    #[test]
    fn manual_finding_crud_and_guide_enrichment() {
        let cat = Catalog::load().expect("catalog");
        let mut vault = PrivacyVault::default();
        let added = add_manual_finding(
            &mut vault,
            &cat,
            FindingKind::Username,
            "alice",
            "GitHub",
            "https://github.com/alice",
            "found via dork",
            false,
        )
        .expect("add manual");
        assert!(!added.deletion_url.is_empty());
        assert_eq!(vault.findings.len(), 1);

        assert!(delete_finding_by_id(&mut vault, &added.id));
        assert!(vault.findings.is_empty());
    }

    #[test]
    fn load_and_csv_import_sanitize_unsafe_url_schemes() {
        let catalog = Catalog::load().expect("catalog");
        let tmp = std::env::temp_dir().join("fpg_unit_test_unsafe_urls.json");
        let _ = fs::remove_file(&tmp);

        let mut vault = PrivacyVault::default();
        let mut bad_finding = mk_finding("username:evil.test:alice", "Evil", "evil.test");
        bad_finding.url = "file:///etc/passwd".into();
        bad_finding.deletion_url = "javascript:alert(1)".into();
        bad_finding.export_url = "cmd:/c calc".into();
        bad_finding.deactivate_url = "https://evil.test/deactivate".into();
        vault.findings.push(bad_finding);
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
