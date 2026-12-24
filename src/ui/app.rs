use crate::actions::ai_report::{
    compute_risk_summary, generate_byo_ai_narrative, generate_offline_ai_summary,
    render_csv_findings, render_html_report, render_json_report, render_markdown_report,
    sanitize_error_snippet, RiskSummary,
};
use crate::actions::broker_mailer::{
    broker_overdue_days, build_erasure_email, build_escalation_email, build_escalation_mailto,
    build_mailto_url, resolve_sender_email, send_erasure_email,
};
use crate::catalog::Catalog;
use crate::connectors::archive_viewer::{
    import_browser_passwords_csv, inspect_data_archive_with_progress,
};
use crate::connectors::imap_inbox::scan_imap_signups;
use crate::fs_safe::write_private_atomic;
use crate::models::{
    ArchiveSummary, BrokerRecord, BrokerStatus, Confidence, Decision, Finding, FindingKind,
    ItemStatus, PrivacyVault, VerificationStatus,
};
use crate::scanner::dorks::{generate_dorks, search_removal_tools, PrivacyDork};
use crate::scanner::email_breach::run_email_and_breach_scan;
use crate::scanner::username::{
    count_selected_sites, run_username_scan, verify_findings_batch, ScanPreset, UsernameScanOptions,
};
use crate::ui::theme::{
    accent_button, apply_theme, card_frame, danger_button, pill, section_header, subcard_frame,
    Palette,
};
use crate::url_guard::validate_external_url;
use crate::vault::{
    add_manual_finding, apply_verification_result, compute_latest_delta, delete_finding_by_id,
    record_scan_snapshot, save_vault, upsert_findings_batch,
};
use chrono::Utc;
use eframe::egui;
use std::collections::{HashMap, HashSet};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{self, Receiver, Sender};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::runtime::Runtime;
use tokio::task::JoinHandle;

const VAULT_ROW_HEIGHT: f32 = 112.0;
const BROKER_ROW_HEIGHT: f32 = 110.0;
const NARRATIVE_DEBOUNCE: Duration = Duration::from_millis(250);
const SAVE_DEBOUNCE: Duration = Duration::from_millis(500);
const BATCH_SMTP_CIRCUIT_BREAKER: usize = 3;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Tab {
    Dashboard,
    IdentityScan,
    FootprintVault,
    DataExplorer,
    DataBrokers,
    DorksRemoval,
    AiReport,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum VaultSort {
    Confidence,
    PlatformAsc,
    Difficulty,
    Status,
}

impl VaultSort {
    fn label(&self) -> &'static str {
        match self {
            Self::Confidence => "Confidence",
            Self::PlatformAsc => "Platform (A-Z)",
            Self::Difficulty => "Difficulty",
            Self::Status => "Status",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ReportPreviewMode {
    Markdown,
    Json,
}

#[derive(Debug, Clone)]
enum PendingConfirm {
    SendSmtp(usize),
    BatchSmtp {
        indices: Vec<usize>,
        delay_secs: u64,
    },
    BulkMarkDelete(Vec<usize>),
    BulkMarkNotMine(Vec<usize>),
    RemoveArchive(usize),
    DeleteFinding {
        id: String,
        platform: String,
    },
}

struct AddFindingDraft {
    open: bool,
    kind: FindingKind,
    identifier: String,
    platform: String,
    url: String,
    metadata: String,
    is_nsfw: bool,
}

impl Default for AddFindingDraft {
    fn default() -> Self {
        Self {
            open: false,
            kind: FindingKind::Username,
            identifier: String::new(),
            platform: String::new(),
            url: String::new(),
            metadata: String::new(),
            is_nsfw: false,
        }
    }
}

/// Panic-safe RAII guard ensuring `GuardApp.busy` is always released if a worker task panics.
struct WorkerGuard {
    tx: Sender<WorkerMsg>,
    ctx: Option<egui::Context>,
    job_id: u64,
    active: bool,
}

impl WorkerGuard {
    fn new(tx: Sender<WorkerMsg>, ctx: Option<egui::Context>, job_id: u64) -> Self {
        Self {
            tx,
            ctx,
            job_id,
            active: true,
        }
    }

    fn disarm(&mut self) {
        self.active = false;
    }
}

impl Drop for WorkerGuard {
    fn drop(&mut self) {
        if self.active {
            let _ = self.tx.send(WorkerMsg::JobPanicked(self.job_id));
            if let Some(ctx) = &self.ctx {
                ctx.request_repaint();
            }
        }
    }
}

fn difficulty_rank(difficulty: &str) -> u8 {
    match difficulty.trim().to_ascii_lowercase().as_str() {
        "easy" => 0,
        "medium" => 1,
        "hard" => 2,
        "limited" => 3,
        "impossible" => 4,
        _ => 5,
    }
}

fn finding_kind_index(kind: &FindingKind) -> usize {
    match kind {
        FindingKind::Username => 0,
        FindingKind::Email => 1,
        FindingKind::Breach => 2,
        FindingKind::InboxSignup => 3,
        FindingKind::WebTrace => 4,
        FindingKind::ArchiveAccount => 5,
    }
}

struct FindingSearchKey {
    platform_low: String,
    domain_low: String,
    identifier_low: String,
    metadata_low: String,
    difficulty_rank: u8,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct VaultFilterKey {
    vault_version: u64,
    search_low: String,
    filter_conf: Option<Confidence>,
    filter_kind: Option<FindingKind>,
    filter_decision: Option<Decision>,
    filter_status: Option<ItemStatus>,
    vault_sort: VaultSort,
    hide_false_positives: bool,
    only_open_items: bool,
    only_nsfw: bool,
    only_has_guide: bool,
    only_delta: bool,
}

struct BrokerSearchKey {
    name_low: String,
    category_low: String,
    email_low: String,
    has_email: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct BrokerFilterKey {
    vault_version: u64,
    search_low: String,
    region: String,
    email_only: bool,
    status_filter: Option<BrokerStatus>,
    overdue_only: bool,
}

struct UiViewCache {
    site_count_key: Option<(ScanPreset, bool)>,
    site_count: usize,

    metrics_version: Option<u64>,
    risk_summary: RiskSummary,
    kind_counts: [usize; 6],
    valid_findings_total: usize,
    delta_new_ids: HashSet<String>,
    delta_reappeared_ids: HashSet<String>,
    delta_resolved_count: usize,

    vault_keys_version: Option<u64>,
    vault_keys: Vec<FindingSearchKey>,
    vault_filter_key: Option<VaultFilterKey>,
    vault_filtered: Vec<usize>,

    broker_keys_loaded: bool,
    broker_keys: Vec<BrokerSearchKey>,
    broker_id_to_idx: HashMap<String, usize>,
    broker_filter_key: Option<BrokerFilterKey>,
    broker_filtered: Vec<usize>,

    erasure_preview_key: Option<(String, u64, String)>,
    erasure_preview: Option<(String, String)>,

    dorks_version: Option<u64>,
    dorks: Vec<PrivacyDork>,

    report_key: Option<(u64, u64, ReportPreviewMode)>,
    report_text: String,
    narrative_dirty_since: Option<Instant>,
}

impl UiViewCache {
    fn new() -> Self {
        Self {
            site_count_key: None,
            site_count: 0,
            metrics_version: None,
            risk_summary: compute_risk_summary(&PrivacyVault::default()),
            kind_counts: [0; 6],
            valid_findings_total: 1,
            delta_new_ids: HashSet::new(),
            delta_reappeared_ids: HashSet::new(),
            delta_resolved_count: 0,
            vault_keys_version: None,
            vault_keys: Vec::new(),
            vault_filter_key: None,
            vault_filtered: Vec::new(),
            broker_keys_loaded: false,
            broker_keys: Vec::new(),
            broker_id_to_idx: HashMap::new(),
            broker_filter_key: None,
            broker_filtered: Vec::new(),
            erasure_preview_key: None,
            erasure_preview: None,
            dorks_version: None,
            dorks: Vec::new(),
            report_key: None,
            report_text: String::new(),
            narrative_dirty_since: None,
        }
    }

    fn ensure_broker_keys(&mut self, catalog: &Catalog) {
        if self.broker_keys_loaded {
            return;
        }
        let brokers = catalog.brokers();
        self.broker_keys.reserve(brokers.len());
        self.broker_id_to_idx.reserve(brokers.len());
        for (idx, b) in brokers.iter().enumerate() {
            self.broker_id_to_idx.insert(b.id.clone(), idx);
            self.broker_keys.push(BrokerSearchKey {
                name_low: b.name.to_lowercase(),
                category_low: b.category.to_lowercase(),
                email_low: b.email.to_lowercase(),
                has_email: !b.email.trim().is_empty(),
            });
        }
        self.broker_keys_loaded = true;
    }

    fn estimated_site_count(&mut self, catalog: &Catalog, opts: &UsernameScanOptions) -> usize {
        let key = (opts.preset, opts.include_nsfw);
        if self.site_count_key != Some(key) {
            self.site_count = count_selected_sites(catalog, opts);
            self.site_count_key = Some(key);
        }
        self.site_count
    }

    fn ensure_vault_metrics(&mut self, vault: &PrivacyVault, vault_version: u64) {
        if self.metrics_version == Some(vault_version) {
            return;
        }
        self.risk_summary = compute_risk_summary(vault);
        let mut counts = [0usize; 6];
        let mut valid_total = 0usize;
        for f in &vault.findings {
            if f.confidence != Confidence::FalsePositive {
                valid_total += 1;
                counts[finding_kind_index(&f.kind)] += 1;
            }
        }
        self.kind_counts = counts;
        self.valid_findings_total = valid_total.max(1);

        self.delta_new_ids.clear();
        self.delta_reappeared_ids.clear();
        self.delta_resolved_count = 0;
        if let Some(delta) = compute_latest_delta(vault) {
            for id in delta.new {
                self.delta_new_ids.insert(id);
            }
            for id in delta.reappeared_after_deletion {
                self.delta_reappeared_ids.insert(id);
            }
            self.delta_resolved_count = delta.resolved.len();
        }
        self.metrics_version = Some(vault_version);
    }

    fn ensure_vault_keys(&mut self, findings: &[Finding], vault_version: u64) {
        if self.vault_keys_version == Some(vault_version) {
            return;
        }
        self.vault_keys.clear();
        self.vault_keys.reserve(findings.len());
        for f in findings {
            self.vault_keys.push(FindingSearchKey {
                platform_low: f.platform.to_lowercase(),
                domain_low: f.domain.to_lowercase(),
                identifier_low: f.identifier.to_lowercase(),
                metadata_low: f.metadata.to_lowercase(),
                difficulty_rank: difficulty_rank(&f.difficulty),
            });
        }
        self.vault_keys_version = Some(vault_version);
    }

    #[allow(clippy::too_many_arguments)]
    fn ensure_vault_filtered(
        &mut self,
        vault: &PrivacyVault,
        vault_version: u64,
        search: &str,
        filter_conf: &Option<Confidence>,
        filter_kind: &Option<FindingKind>,
        filter_decision: &Option<Decision>,
        filter_status: &Option<ItemStatus>,
        vault_sort: VaultSort,
        hide_false_positives: bool,
        only_open_items: bool,
        only_nsfw: bool,
        only_has_guide: bool,
        only_delta: bool,
    ) -> &[usize] {
        let search_low = search.to_lowercase();
        let key = VaultFilterKey {
            vault_version,
            search_low: search_low.clone(),
            filter_conf: filter_conf.clone(),
            filter_kind: filter_kind.clone(),
            filter_decision: filter_decision.clone(),
            filter_status: filter_status.clone(),
            vault_sort,
            hide_false_positives,
            only_open_items,
            only_nsfw,
            only_has_guide,
            only_delta,
        };
        if self.vault_filter_key.as_ref() == Some(&key) {
            return &self.vault_filtered;
        }

        self.ensure_vault_metrics(vault, vault_version);
        self.ensure_vault_keys(&vault.findings, vault_version);

        let findings = &vault.findings;
        let keys = &self.vault_keys;
        let delta_new = &self.delta_new_ids;
        let delta_reappeared = &self.delta_reappeared_ids;
        let mut indices: Vec<usize> = findings
            .iter()
            .enumerate()
            .filter(|&(idx, f)| {
                if hide_false_positives && f.confidence == Confidence::FalsePositive {
                    return false;
                }
                if only_open_items && f.status != ItemStatus::Open {
                    return false;
                }
                if only_nsfw && !f.is_nsfw {
                    return false;
                }
                if only_has_guide && f.deletion_url.trim().is_empty() {
                    return false;
                }
                if only_delta
                    && !delta_new.contains(&f.id)
                    && !delta_reappeared.contains(&f.id)
                {
                    return false;
                }
                if let Some(c) = filter_conf
                    && &f.confidence != c
                {
                    return false;
                }
                if let Some(k) = filter_kind
                    && &f.kind != k
                {
                    return false;
                }
                if let Some(d) = filter_decision
                    && &f.decision != d
                {
                    return false;
                }
                if let Some(s) = filter_status
                    && &f.status != s
                {
                    return false;
                }
                if !search_low.is_empty() {
                    let sk = &keys[idx];
                    let hit = sk.platform_low.contains(&search_low)
                        || sk.domain_low.contains(&search_low)
                        || sk.identifier_low.contains(&search_low)
                        || sk.metadata_low.contains(&search_low);
                    if !hit {
                        return false;
                    }
                }
                true
            })
            .map(|(i, _)| i)
            .collect();

        match vault_sort {
            VaultSort::Confidence => {
                indices.sort_by(|&a, &b| {
                    findings[a]
                        .confidence
                        .cmp(&findings[b].confidence)
                        .then_with(|| keys[a].platform_low.cmp(&keys[b].platform_low))
                });
            }
            VaultSort::PlatformAsc => {
                indices.sort_by(|&a, &b| keys[a].platform_low.cmp(&keys[b].platform_low));
            }
            VaultSort::Difficulty => {
                indices.sort_by(|&a, &b| {
                    keys[a]
                        .difficulty_rank
                        .cmp(&keys[b].difficulty_rank)
                        .then_with(|| keys[a].platform_low.cmp(&keys[b].platform_low))
                });
            }
            VaultSort::Status => {
                indices.sort_by(|&a, &b| {
                    findings[a]
                        .status
                        .label()
                        .cmp(findings[b].status.label())
                        .then_with(|| keys[a].platform_low.cmp(&keys[b].platform_low))
                });
            }
        }

        self.vault_filtered = indices;
        self.vault_filter_key = Some(key);
        &self.vault_filtered
    }

    #[allow(clippy::too_many_arguments)]
    fn ensure_brokers_filtered(
        &mut self,
        catalog: &Catalog,
        vault: &PrivacyVault,
        vault_version: u64,
        search: &str,
        region: &str,
        email_only: bool,
        status_filter: &Option<BrokerStatus>,
        overdue_only: bool,
    ) -> &[usize] {
        self.ensure_broker_keys(catalog);
        let search_low = search.to_lowercase();
        let key = BrokerFilterKey {
            vault_version: if status_filter.is_some() || overdue_only {
                vault_version
            } else {
                0
            },
            search_low: search_low.clone(),
            region: region.to_string(),
            email_only,
            status_filter: status_filter.clone(),
            overdue_only,
        };
        if self.broker_filter_key.as_ref() == Some(&key) {
            return &self.broker_filtered;
        }

        let brokers = catalog.brokers();
        let today = Utc::now().date_naive();
        self.broker_filtered = self
            .broker_keys
            .iter()
            .enumerate()
            .filter(|&(idx, bk)| {
                let b = &brokers[idx];
                if email_only && !bk.has_email {
                    return false;
                }
                if !Catalog::broker_matches_jurisdiction(b, region) {
                    return false;
                }
                if !search_low.is_empty()
                    && !bk.name_low.contains(&search_low)
                    && !bk.category_low.contains(&search_low)
                    && !bk.email_low.contains(&search_low)
                {
                    return false;
                }
                let rec = vault.broker_records.get(&b.id);
                if let Some(st_filter) = status_filter {
                    let current = rec
                        .map(|r| &r.status)
                        .unwrap_or(&BrokerStatus::NotSent);
                    if current != st_filter {
                        return false;
                    }
                }
                if overdue_only {
                    let is_overdue = rec
                        .and_then(|r| broker_overdue_days(b, r, today))
                        .is_some();
                    if !is_overdue {
                        return false;
                    }
                }
                true
            })
            .map(|(idx, _)| idx)
            .collect();
        self.broker_filter_key = Some(key);
        &self.broker_filtered
    }

    fn ensure_erasure_preview(
        &mut self,
        catalog: &Catalog,
        selected_broker_id: Option<&str>,
        vault: &PrivacyVault,
        identity_version: u64,
    ) -> Option<&(String, String)> {
        let bid = selected_broker_id?;
        self.ensure_broker_keys(catalog);
        let sender = resolve_sender_email(&vault.smtp, &vault.identity);
        let key = (bid.to_string(), identity_version, sender.to_string());
        if self.erasure_preview_key.as_ref() != Some(&key) {
            let brokers = catalog.brokers();
            self.erasure_preview = self
                .broker_id_to_idx
                .get(bid)
                .map(|&idx| build_erasure_email(&brokers[idx], &vault.identity, sender));
            self.erasure_preview_key = Some(key);
        }
        self.erasure_preview.as_ref()
    }

    fn ensure_dorks(&mut self, vault: &PrivacyVault, identity_version: u64) -> &[PrivacyDork] {
        if self.dorks_version != Some(identity_version) {
            self.dorks = generate_dorks(&vault.identity);
            self.dorks_version = Some(identity_version);
        }
        &self.dorks
    }

    fn mark_narrative_typing(&mut self, now: Instant) {
        self.narrative_dirty_since = Some(now);
    }

    fn ensure_report_preview(
        &mut self,
        vault: &PrivacyVault,
        vault_version: u64,
        narrative_version: u64,
        mode: ReportPreviewMode,
        now: Instant,
    ) -> (&str, Option<Duration>) {
        let target = (vault_version, narrative_version, mode);
        if self.report_key == Some(target) {
            return (&self.report_text, None);
        }

        let only_narrative_changed = self
            .report_key
            .is_some_and(|(vv, _nv, m)| vv == vault_version && m == mode);

        if only_narrative_changed
            && let Some(since) = self.narrative_dirty_since
        {
            let elapsed = now.saturating_duration_since(since);
            if elapsed < NARRATIVE_DEBOUNCE {
                return (&self.report_text, Some(NARRATIVE_DEBOUNCE - elapsed));
            }
        }

        self.report_text = match mode {
            ReportPreviewMode::Markdown => render_markdown_report(vault),
            ReportPreviewMode::Json => render_json_report(vault),
        };
        self.report_key = Some(target);
        self.narrative_dirty_since = None;
        (&self.report_text, None)
    }
}

enum WorkerMsg {
    Log(String),
    ScanProgress(u64, usize, usize),
    UsernameScanDone(u64, Vec<Finding>, bool),
    EmailScanDone(u64, Vec<Finding>),
    ImapScanDone(u64, Result<Vec<Finding>, String>),
    CsvImportDone(u64, Result<Vec<Finding>, String>),
    ArchiveInspectDone(u64, Result<ArchiveSummary, String>),
    VerifyDone(u64, Vec<(String, VerificationStatus)>, bool),
    BrokerSent(u64, String, Result<(), String>),
    BatchBrokerProgress(u64, usize, usize, String, Result<(), String>),
    BatchBrokerDone(u64, usize, usize, bool, bool),
    AiDone(u64, Result<String, String>),
    SaveDone(u64, Result<(), String>),
    JobPanicked(u64),
}

pub struct GuardApp {
    catalog: Arc<Catalog>,
    vault: PrivacyVault,
    vault_path: PathBuf,
    rt: Arc<Runtime>,
    tx: Sender<WorkerMsg>,
    rx: Receiver<WorkerMsg>,

    corrupt_recovery: Option<(PathBuf, String)>,

    dark_mode: bool,
    palette: Palette,
    tab: Tab,
    busy: bool,
    active_job: String,
    current_job_id: u64,
    active_job_handle: Option<JoinHandle<()>>,
    cancel_flag: Arc<AtomicBool>,
    progress: (usize, usize),
    logs: Vec<String>,
    toast: Option<(String, bool)>,

    // Debounced async vault persistence
    vault_dirty_since: Option<Instant>,
    save_seq: u64,
    save_in_flight: bool,

    // Confirmation modal & add finding modal
    pending_confirm: Option<PendingConfirm>,
    add_finding: AddFindingDraft,

    // Identity draft inputs
    new_username: String,
    new_email: String,
    new_name: String,
    new_phone: String,
    scan_opts: UsernameScanOptions,

    // Vault filters
    vault_search: String,
    filter_conf: Option<Confidence>,
    filter_kind: Option<FindingKind>,
    filter_decision: Option<Decision>,
    filter_status: Option<ItemStatus>,
    vault_sort: VaultSort,
    hide_false_positives: bool,
    only_open_items: bool,
    only_nsfw: bool,
    only_has_guide: bool,
    only_delta: bool,

    // Broker tab state
    broker_search: String,
    broker_region: String,
    broker_email_only: bool,
    broker_status_filter: Option<BrokerStatus>,
    broker_overdue_only: bool,
    selected_broker_id: Option<String>,
    escalation_broker_id: Option<String>,
    selected_broker_ids: HashSet<String>,
    batch_smtp_delay_secs: u64,
    batch_smtp_cap: usize,

    // Archive viewer state
    selected_archive_idx: usize,
    archive_filter: String,

    // Report preview mode
    report_preview: ReportPreviewMode,

    // Monotonic revision counters & derived view cache
    vault_version: u64,
    identity_version: u64,
    narrative_version: u64,
    cache: UiViewCache,
}

impl GuardApp {
    pub fn new(
        cc: &eframe::CreationContext<'_>,
        catalog: Arc<Catalog>,
        vault: PrivacyVault,
        vault_path: PathBuf,
        rt: Arc<Runtime>,
        corrupt_recovery: Option<(PathBuf, String)>,
    ) -> Self {
        let dark_mode = true;
        let palette = apply_theme(&cc.egui_ctx, dark_mode);
        let cache = UiViewCache::new();

        // Warm embedded catalogs in background without blocking first frame
        let preload_cat = catalog.clone();
        let preload_ctx = cc.egui_ctx.clone();
        rt.spawn_blocking(move || {
            preload_cat.preload_all();
            preload_ctx.request_repaint();
        });

        let (tx, rx) = mpsc::channel();
        let mut logs = vec![
            "FxckPrivicy Guard initialized locally. Zero telemetry active.".to_string(),
        ];
        if let Some((ref backup, ref err)) = corrupt_recovery {
            logs.push(format!(
                "Recovered from corrupt vault ({err}). Original backed up to {}",
                backup.display()
            ));
        }

        Self {
            catalog,
            vault,
            vault_path,
            rt,
            tx,
            rx,
            corrupt_recovery,
            dark_mode,
            palette,
            tab: Tab::Dashboard,
            busy: false,
            active_job: String::new(),
            current_job_id: 0,
            active_job_handle: None,
            cancel_flag: Arc::new(AtomicBool::new(false)),
            progress: (0, 0),
            logs,
            toast: None,
            vault_dirty_since: None,
            save_seq: 0,
            save_in_flight: false,
            pending_confirm: None,
            add_finding: AddFindingDraft::default(),
            new_username: String::new(),
            new_email: String::new(),
            new_name: String::new(),
            new_phone: String::new(),
            scan_opts: UsernameScanOptions::default(),
            vault_search: String::new(),
            filter_conf: None,
            filter_kind: None,
            filter_decision: None,
            filter_status: None,
            vault_sort: VaultSort::Confidence,
            hide_false_positives: true,
            only_open_items: false,
            only_nsfw: false,
            only_has_guide: false,
            only_delta: false,
            broker_search: String::new(),
            broker_region: "all".to_string(),
            broker_email_only: false,
            broker_status_filter: None,
            broker_overdue_only: false,
            selected_broker_id: None,
            escalation_broker_id: None,
            selected_broker_ids: HashSet::new(),
            batch_smtp_delay_secs: 4,
            batch_smtp_cap: 25,
            selected_archive_idx: 0,
            archive_filter: String::new(),
            report_preview: ReportPreviewMode::Markdown,
            vault_version: 1,
            identity_version: 1,
            narrative_version: 1,
            cache,
        }
    }

    fn bump_vault(&mut self) {
        self.vault_version = self.vault_version.wrapping_add(1);
    }

    fn bump_identity(&mut self) {
        self.identity_version = self.identity_version.wrapping_add(1);
    }

    fn bump_narrative(&mut self) {
        self.narrative_version = self.narrative_version.wrapping_add(1);
    }

    fn begin_job(&mut self, label: impl Into<String>) -> (u64, Arc<AtomicBool>) {
        self.current_job_id = self.current_job_id.wrapping_add(1);
        self.busy = true;
        self.active_job = label.into();
        self.progress = (0, 0);
        self.cancel_flag = Arc::new(AtomicBool::new(false));
        (self.current_job_id, self.cancel_flag.clone())
    }

    fn finish_job(&mut self) {
        self.busy = false;
        self.active_job.clear();
        self.progress = (0, 0);
        self.active_job_handle = None;
    }

    fn cancel_active_job(&mut self) {
        if !self.busy {
            return;
        }
        self.cancel_flag.store(true, Ordering::Relaxed);
        if let Some(handle) = self.active_job_handle.take() {
            handle.abort();
        }
        let job_name = self.active_job.clone();
        self.current_job_id = self.current_job_id.wrapping_add(1);
        self.busy = false;
        self.active_job.clear();
        self.progress = (0, 0);
        let msg = format!("Cancelled job: {job_name}");
        self.push_log(&msg);
        self.set_toast(msg, false);
    }

    fn open_external_url(&mut self, raw: &str, allow_mailto: bool) {
        match validate_external_url(raw, allow_mailto) {
            Ok(valid) => {
                if let Err(e) = open::that(&valid) {
                    self.set_toast(format!("Failed to open link: {e}"), true);
                }
            }
            Err(reason) => {
                self.set_toast(format!("Blocked unsafe URL: {reason}"), true);
            }
        }
    }

    fn set_toast(&mut self, msg: impl Into<String>, is_error: bool) {
        self.toast = Some((msg.into(), is_error));
    }

    fn push_log(&mut self, msg: impl Into<String>) {
        let line = format!("[{}] {}", Utc::now().format("%H:%M:%S"), msg.into());
        self.logs.push(line);
        if self.logs.len() > 300 {
            let drain = self.logs.len() - 300;
            self.logs.drain(..drain);
        }
    }

    /// Synchronous vault save returning honest `Result` for explicit saves (`Ctrl+S` / `Save Vault`).
    fn persist_now(&mut self) -> anyhow::Result<()> {
        match save_vault(&self.vault_path, &self.vault) {
            Ok(()) => {
                self.vault_dirty_since = None;
                Ok(())
            }
            Err(e) => {
                let msg = format!("Save error: {e}");
                self.push_log(&msg);
                self.set_toast(msg, true);
                Err(e)
            }
        }
    }

    /// Schedules a debounced asynchronous vault save off the UI thread.
    fn schedule_save(&mut self) {
        self.save_seq = self.save_seq.wrapping_add(1);
        self.vault_dirty_since = Some(Instant::now());
    }

    fn maybe_flush_debounced_save(&mut self, ctx: &egui::Context) {
        let Some(since) = self.vault_dirty_since else {
            return;
        };
        if self.save_in_flight {
            return;
        }
        let elapsed = since.elapsed();
        if elapsed < SAVE_DEBOUNCE {
            ctx.request_repaint_after(SAVE_DEBOUNCE - elapsed);
            return;
        }
        self.vault_dirty_since = None;
        self.save_in_flight = true;
        let seq = self.save_seq;
        let path = self.vault_path.clone();
        let vault_snapshot = self.vault.clone();
        let tx = self.tx.clone();
        let ctx_c = ctx.clone();
        self.rt.spawn_blocking(move || {
            let res = save_vault(&path, &vault_snapshot).map_err(|e| e.to_string());
            let _ = tx.send(WorkerMsg::SaveDone(seq, res));
            ctx_c.request_repaint();
        });
    }

    fn handle_shortcuts(&mut self, ctx: &egui::Context) {
        let ctrl = ctx.input(|i| i.modifiers.command || i.modifiers.ctrl);
        if !ctrl {
            return;
        }
        if ctx.input(|i| i.key_pressed(egui::Key::S)) && self.persist_now().is_ok() {
            self.push_log("Vault saved locally.");
            self.set_toast("Vault saved locally.", false);
        }
        let keys = [
            (egui::Key::Num1, Tab::Dashboard),
            (egui::Key::Num2, Tab::IdentityScan),
            (egui::Key::Num3, Tab::FootprintVault),
            (egui::Key::Num4, Tab::DataExplorer),
            (egui::Key::Num5, Tab::DataBrokers),
            (egui::Key::Num6, Tab::DorksRemoval),
            (egui::Key::Num7, Tab::AiReport),
        ];
        for (k, t) in keys {
            if ctx.input(|i| i.key_pressed(k)) {
                self.tab = t;
            }
        }
    }

    fn poll_worker(&mut self) {
        while let Ok(msg) = self.rx.try_recv() {
            match msg {
                WorkerMsg::Log(s) => self.push_log(s),
                WorkerMsg::SaveDone(seq, res) => {
                    self.save_in_flight = false;
                    if let Err(e) = res {
                        let msg = format!("Background save error: {e}");
                        self.push_log(&msg);
                        self.set_toast(msg, true);
                    } else if seq != self.save_seq && self.vault_dirty_since.is_none() {
                        self.vault_dirty_since = Some(Instant::now());
                    }
                }
                WorkerMsg::ScanProgress(job_id, done, total) => {
                    if job_id == self.current_job_id {
                        self.progress = (done, total);
                    }
                }
                WorkerMsg::JobPanicked(job_id) => {
                    if job_id == self.current_job_id {
                        let name = self.active_job.clone();
                        self.finish_job();
                        let msg = format!("Background job '{name}' terminated unexpectedly.");
                        self.push_log(&msg);
                        self.set_toast(msg, true);
                    }
                }
                WorkerMsg::UsernameScanDone(job_id, items, cancelled) => {
                    if job_id != self.current_job_id {
                        continue;
                    }
                    let count = upsert_findings_batch(&mut self.vault, items);
                    record_scan_snapshot(&mut self.vault);
                    self.bump_vault();
                    self.finish_job();
                    let status_msg = if cancelled {
                        format!("Username scan cancelled; merged {count} partial hits.")
                    } else {
                        format!("Username scan complete: {count} verified hits merged.")
                    };
                    self.push_log(&status_msg);
                    self.set_toast(status_msg, false);
                    self.schedule_save();
                }
                WorkerMsg::EmailScanDone(job_id, items) => {
                    if job_id != self.current_job_id {
                        continue;
                    }
                    let count = upsert_findings_batch(&mut self.vault, items);
                    record_scan_snapshot(&mut self.vault);
                    self.bump_vault();
                    self.finish_job();
                    let status_msg = format!("Email & breach scan complete: {count} items merged.");
                    self.push_log(&status_msg);
                    self.set_toast(status_msg, false);
                    self.schedule_save();
                }
                WorkerMsg::ImapScanDone(job_id, res) => {
                    if job_id != self.current_job_id {
                        continue;
                    }
                    self.finish_job();
                    match res {
                        Ok(items) => {
                            let count = upsert_findings_batch(&mut self.vault, items);
                            record_scan_snapshot(&mut self.vault);
                            self.bump_vault();
                            let msg =
                                format!("IMAP read-only scan discovered {count} signup domains.");
                            self.push_log(&msg);
                            self.set_toast(msg, false);
                            self.schedule_save();
                        }
                        Err(e) => {
                            let msg = format!("IMAP scan error: {e}");
                            self.push_log(&msg);
                            self.set_toast(msg, true);
                        }
                    }
                }
                WorkerMsg::CsvImportDone(job_id, res) => {
                    if job_id != self.current_job_id {
                        continue;
                    }
                    self.finish_job();
                    match res {
                        Ok(items) => {
                            let n = upsert_findings_batch(&mut self.vault, items);
                            record_scan_snapshot(&mut self.vault);
                            self.bump_vault();
                            let msg = format!(
                                "Imported {n} saved sites from browser CSV (passwords stripped)."
                            );
                            self.push_log(&msg);
                            self.set_toast(msg, false);
                            self.schedule_save();
                        }
                        Err(e) => {
                            let msg = format!("Browser CSV error: {e}");
                            self.push_log(&msg);
                            self.set_toast(msg, true);
                        }
                    }
                }
                WorkerMsg::ArchiveInspectDone(job_id, res) => {
                    if job_id != self.current_job_id {
                        continue;
                    }
                    self.finish_job();
                    match res {
                        Ok(summary) => {
                            let msg = format!(
                                "Connected archive '{}' ({} records).",
                                summary.source_name, summary.total_items
                            );
                            self.push_log(&msg);
                            self.set_toast(msg, false);
                            self.vault.archives.push(summary);
                            self.selected_archive_idx =
                                self.vault.archives.len().saturating_sub(1);
                            self.bump_vault();
                            self.schedule_save();
                        }
                        Err(e) => {
                            let msg = format!("Archive read error: {e}");
                            self.push_log(&msg);
                            self.set_toast(msg, true);
                        }
                    }
                }
                WorkerMsg::VerifyDone(job_id, results, cancelled) => {
                    if job_id != self.current_job_id {
                        continue;
                    }
                    self.finish_job();
                    let mut gone = 0usize;
                    let mut present = 0usize;
                    let mut errors = 0usize;
                    let mut idx_map: HashMap<String, usize> = self
                        .vault
                        .findings
                        .iter()
                        .enumerate()
                        .map(|(i, f)| (f.id.clone(), i))
                        .collect();
                    for (fid, outcome) in results {
                        match outcome {
                            VerificationStatus::VerifiedGone => gone += 1,
                            VerificationStatus::StillPresent => present += 1,
                            VerificationStatus::ProbeError => errors += 1,
                        }
                        if let Some(&idx) = idx_map.get(&fid) {
                            apply_verification_result(&mut self.vault.findings[idx], outcome);
                        }
                        idx_map.remove(&fid);
                    }
                    self.bump_vault();
                    let msg = if cancelled {
                        format!(
                            "Verification cancelled: {gone} gone, {present} still present, {errors} probe errors."
                        )
                    } else {
                        format!(
                            "Verification complete: {gone} gone, {present} still present, {errors} probe errors."
                        )
                    };
                    self.push_log(&msg);
                    self.set_toast(msg, false);
                    self.schedule_save();
                }
                WorkerMsg::BrokerSent(job_id, bid, res) => {
                    if job_id != self.current_job_id {
                        continue;
                    }
                    let now = Utc::now().format("%Y-%m-%d %H:%M").to_string();
                    match res {
                        Ok(()) => {
                            let existing_notes = self
                                .vault
                                .broker_records
                                .get(&bid)
                                .map(|r| r.notes.clone())
                                .unwrap_or_default();
                            let notes = if existing_notes.trim().is_empty() {
                                "Erasure email dispatched".to_string()
                            } else {
                                existing_notes
                            };
                            self.vault.broker_records.insert(
                                bid.clone(),
                                BrokerRecord {
                                    broker_id: bid.clone(),
                                    status: BrokerStatus::Emailed,
                                    updated_at: now,
                                    notes,
                                },
                            );
                            self.bump_vault();
                            let msg = format!("Sent erasure request to broker: {bid}");
                            self.push_log(&msg);
                            self.set_toast(msg, false);
                        }
                        Err(e) => {
                            let msg = format!("Broker {bid} send failed: {e}");
                            self.push_log(&msg);
                            self.set_toast(msg, true);
                        }
                    }
                    self.finish_job();
                    self.schedule_save();
                }
                WorkerMsg::BatchBrokerProgress(job_id, done, total, bid, res) => {
                    if job_id != self.current_job_id {
                        continue;
                    }
                    self.progress = (done, total);
                    let now = Utc::now().format("%Y-%m-%d %H:%M").to_string();
                    match res {
                        Ok(()) => {
                            let existing_notes = self
                                .vault
                                .broker_records
                                .get(&bid)
                                .map(|r| r.notes.clone())
                                .unwrap_or_default();
                            let notes = if existing_notes.trim().is_empty() {
                                "Erasure email dispatched (batch)".to_string()
                            } else {
                                existing_notes
                            };
                            self.vault.broker_records.insert(
                                bid.clone(),
                                BrokerRecord {
                                    broker_id: bid.clone(),
                                    status: BrokerStatus::Emailed,
                                    updated_at: now,
                                    notes,
                                },
                            );
                            self.selected_broker_ids.remove(&bid);
                            self.bump_vault();
                            self.push_log(format!("Batch [{done}/{total}] emailed {bid}"));
                        }
                        Err(e) => {
                            self.push_log(format!("Batch [{done}/{total}] failed {bid}: {e}"));
                        }
                    }
                }
                WorkerMsg::BatchBrokerDone(job_id, sent, failed, cancelled, tripped) => {
                    if job_id != self.current_job_id {
                        continue;
                    }
                    self.finish_job();
                    let msg = if tripped {
                        format!(
                            "Batch SMTP halted by circuit-breaker after {BATCH_SMTP_CIRCUIT_BREAKER} consecutive failures ({sent} sent, {failed} failed)."
                        )
                    } else if cancelled {
                        format!("Batch SMTP cancelled ({sent} sent, {failed} failed).")
                    } else {
                        format!("Batch SMTP complete: {sent} sent, {failed} failed.")
                    };
                    self.push_log(&msg);
                    self.set_toast(msg, tripped || failed > 0);
                    self.schedule_save();
                }
                WorkerMsg::AiDone(job_id, res) => {
                    if job_id != self.current_job_id {
                        continue;
                    }
                    self.finish_job();
                    match res {
                        Ok(text) => {
                            self.vault.ai_narrative = text;
                            self.cache.narrative_dirty_since = None;
                            self.bump_narrative();
                            self.push_log("AI privacy report updated.");
                            self.set_toast("AI privacy report updated.", false);
                            self.schedule_save();
                        }
                        Err(e) => {
                            let clean = sanitize_error_snippet(&e, 300);
                            let msg = format!("AI error: {clean}");
                            self.push_log(&msg);
                            self.set_toast(msg, true);
                        }
                    }
                }
            }
        }
    }

    fn launch_username_scan(&mut self, ctx: &egui::Context) {
        if self.busy {
            return;
        }
        if self.vault.identity.usernames.is_empty() {
            self.set_toast("Add at least one username in Identity & Scan first.", true);
            self.tab = Tab::IdentityScan;
            return;
        }
        let (job_id, cancel) =
            self.begin_job(format!("Username Scan ({})", self.scan_opts.preset.label()));
        let catalog = self.catalog.clone();
        let usernames = self.vault.identity.usernames.clone();
        let opts = self.scan_opts.clone();
        let tx = self.tx.clone();
        let ctx_c = ctx.clone();
        self.push_log(format!("Starting {} scan...", opts.preset.label()));

        let handle = self.rt.spawn(async move {
            let mut guard = WorkerGuard::new(tx.clone(), Some(ctx_c.clone()), job_id);
            let mut last_tick = 0usize;
            let hits =
                run_username_scan(catalog, usernames, opts, cancel.clone(), |done, total, found| {
                    if let Some(f) = found {
                        let _ = tx.send(WorkerMsg::Log(format!(
                            "Found [{}] {} -> {}",
                            f.platform, f.identifier, f.url
                        )));
                    }
                    if done.saturating_sub(last_tick) >= 15 || done == total {
                        last_tick = done;
                        let _ = tx.send(WorkerMsg::ScanProgress(job_id, done, total));
                        ctx_c.request_repaint();
                    }
                })
                .await;
            let was_cancelled = cancel.load(Ordering::Relaxed);
            guard.disarm();
            let _ = tx.send(WorkerMsg::UsernameScanDone(job_id, hits, was_cancelled));
            ctx_c.request_repaint();
        });
        self.active_job_handle = Some(handle);
    }

    fn launch_email_breach_scan(&mut self, ctx: &egui::Context) {
        if self.busy {
            return;
        }
        if self.vault.identity.emails.is_empty() {
            self.set_toast(
                "Add at least one email address in Identity & Scan first.",
                true,
            );
            self.tab = Tab::IdentityScan;
            return;
        }
        let (job_id, _cancel) = self.begin_job("Email & Breach Audit");
        let catalog = self.catalog.clone();
        let emails = self.vault.identity.emails.clone();
        let tx = self.tx.clone();
        let ctx_c = ctx.clone();
        self.push_log("Running email probes & public breach checks...");

        let handle = self.rt.spawn(async move {
            let mut guard = WorkerGuard::new(tx.clone(), Some(ctx_c.clone()), job_id);
            let hits = run_email_and_breach_scan(&catalog, &emails).await;
            guard.disarm();
            let _ = tx.send(WorkerMsg::EmailScanDone(job_id, hits));
            ctx_c.request_repaint();
        });
        self.active_job_handle = Some(handle);
    }

    fn launch_verification(&mut self, ctx: &egui::Context, findings: Vec<Finding>) {
        if self.busy || findings.is_empty() {
            return;
        }
        let total = findings.len();
        let (job_id, cancel) = self.begin_job(format!("Verifying {total} Finding(s)"));
        self.progress = (0, total);
        let catalog = self.catalog.clone();
        let tx = self.tx.clone();
        let ctx_c = ctx.clone();
        self.push_log(format!("Re-verifying {total} finding(s) for deletion..."));

        let handle = self.rt.spawn(async move {
            let mut guard = WorkerGuard::new(tx.clone(), Some(ctx_c.clone()), job_id);
            let results =
                verify_findings_batch(catalog, findings, cancel.clone(), |done, tot| {
                    let _ = tx.send(WorkerMsg::ScanProgress(job_id, done, tot));
                    ctx_c.request_repaint();
                })
                .await;
            let was_cancelled = cancel.load(Ordering::Relaxed);
            guard.disarm();
            let _ = tx.send(WorkerMsg::VerifyDone(job_id, results, was_cancelled));
            ctx_c.request_repaint();
        });
        self.active_job_handle = Some(handle);
    }

    fn launch_single_broker_smtp(&mut self, ctx: &egui::Context, broker_idx: usize) {
        if self.busy {
            return;
        }
        let broker = self.catalog.brokers()[broker_idx].clone();
        let (job_id, _cancel) = self.begin_job(format!("Emailing {}", broker.name));
        let smtp = self.vault.smtp.clone();
        let id = self.vault.identity.clone();
        let tx = self.tx.clone();
        let ctx_c = ctx.clone();
        self.push_log(format!("Sending erasure email to {}...", broker.name));

        let handle = self.rt.spawn(async move {
            let mut guard = WorkerGuard::new(tx.clone(), Some(ctx_c.clone()), job_id);
            let res = send_erasure_email(&smtp, &broker, &id)
                .await
                .map_err(|e| e.to_string());
            guard.disarm();
            let _ = tx.send(WorkerMsg::BrokerSent(job_id, broker.id, res));
            ctx_c.request_repaint();
        });
        self.active_job_handle = Some(handle);
    }

    fn launch_batch_broker_smtp(
        &mut self,
        ctx: &egui::Context,
        indices: Vec<usize>,
        delay_secs: u64,
    ) {
        if self.busy || indices.is_empty() {
            return;
        }
        let all_brokers = self.catalog.brokers();
        let brokers: Vec<_> = indices
            .into_iter()
            .filter_map(|i| all_brokers.get(i).cloned())
            .filter(|b| !b.email.trim().is_empty())
            .collect();
        let total = brokers.len();
        if total == 0 {
            self.set_toast("No email-capable brokers selected.", true);
            return;
        }
        let (job_id, cancel) = self.begin_job(format!("Batch SMTP ({total} brokers)"));
        self.progress = (0, total);
        let smtp = self.vault.smtp.clone();
        let id = self.vault.identity.clone();
        let tx = self.tx.clone();
        let ctx_c = ctx.clone();
        self.push_log(format!(
            "Starting rate-limited batch SMTP for {total} brokers ({delay_secs}s delay)..."
        ));

        let handle = self.rt.spawn(async move {
            let mut guard = WorkerGuard::new(tx.clone(), Some(ctx_c.clone()), job_id);
            let mut sent = 0usize;
            let mut failed = 0usize;
            let mut consecutive_failures = 0usize;
            let mut tripped = false;

            for (i, broker) in brokers.iter().enumerate() {
                if cancel.load(Ordering::Relaxed) {
                    break;
                }
                let res = send_erasure_email(&smtp, broker, &id)
                    .await
                    .map_err(|e| e.to_string());
                match &res {
                    Ok(()) => {
                        sent += 1;
                        consecutive_failures = 0;
                    }
                    Err(_) => {
                        failed += 1;
                        consecutive_failures += 1;
                    }
                }
                let _ = tx.send(WorkerMsg::BatchBrokerProgress(
                    job_id,
                    i + 1,
                    total,
                    broker.id.clone(),
                    res,
                ));
                ctx_c.request_repaint();

                if consecutive_failures >= BATCH_SMTP_CIRCUIT_BREAKER {
                    tripped = true;
                    break;
                }
                if i + 1 < total && !cancel.load(Ordering::Relaxed) {
                    tokio::time::sleep(Duration::from_secs(delay_secs.max(1))).await;
                }
            }
            let was_cancelled = cancel.load(Ordering::Relaxed);
            guard.disarm();
            let _ = tx.send(WorkerMsg::BatchBrokerDone(
                job_id,
                sent,
                failed,
                was_cancelled,
                tripped,
            ));
            ctx_c.request_repaint();
        });
        self.active_job_handle = Some(handle);
    }

    fn draw_sidebar(&mut self, ui: &mut egui::Ui) {
        let p = self.palette;
        self.cache.ensure_vault_metrics(&self.vault, self.vault_version);
        let open_total = self.cache.risk_summary.open_total;

        ui.add_space(10.0);
        ui.horizontal(|ui| {
            egui::Frame::new()
                .fill(p.accent_soft)
                .stroke(egui::Stroke::new(1.0, p.accent))
                .corner_radius(egui::CornerRadius::same(8))
                .inner_margin(egui::Margin::symmetric(8, 5))
                .show(ui, |ui| {
                    ui.label(
                        egui::RichText::new("FPG")
                            .color(p.accent)
                            .size(13.0)
                            .strong(),
                    );
                });
            ui.vertical(|ui| {
                ui.label(
                    egui::RichText::new("FxckPrivicy Guard")
                        .color(p.text_primary)
                        .size(15.5)
                        .strong(),
                );
                ui.label(
                    egui::RichText::new("Local-First Privacy Suite")
                        .size(11.0)
                        .color(p.text_muted),
                );
            });
        });

        ui.add_space(10.0);
        ui.separator();
        ui.add_space(6.0);

        let nav_items: [(Tab, &str, &str, Option<usize>); 7] = [
            (Tab::Dashboard, "Dashboard", "1", None),
            (Tab::IdentityScan, "Identity & Scan", "2", None),
            (Tab::FootprintVault, "Footprint Vault", "3", Some(open_total)),
            (
                Tab::DataExplorer,
                "Inbox & Archives",
                "4",
                Some(self.vault.archives.len()),
            ),
            (
                Tab::DataBrokers,
                "Data Brokers",
                "5",
                Some(self.vault.broker_records.len()),
            ),
            (Tab::DorksRemoval, "Dorks & Removal", "6", None),
            (Tab::AiReport, "AI Report & Export", "7", None),
        ];

        for (t, label, shortcut, badge) in nav_items {
            let selected = self.tab == t;
            let fill = if selected {
                p.accent_soft
            } else {
                egui::Color32::TRANSPARENT
            };
            let stroke = if selected {
                egui::Stroke::new(1.0, p.accent)
            } else {
                egui::Stroke::NONE
            };
            let text_col = if selected { p.accent } else { p.text_primary };

            let resp = egui::Frame::new()
                .fill(fill)
                .stroke(stroke)
                .corner_radius(egui::CornerRadius::same(8))
                .inner_margin(egui::Margin::symmetric(10, 7))
                .show(ui, |ui| {
                    ui.set_width(ui.available_width());
                    ui.horizontal(|ui| {
                        ui.label(
                            egui::RichText::new(label)
                                .color(text_col)
                                .size(13.5)
                                .strong(),
                        );
                        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                            if let Some(n) = badge {
                                if n > 0 {
                                    pill(
                                        ui,
                                        &n.to_string(),
                                        if selected { p.accent } else { p.text_muted },
                                    );
                                }
                            } else {
                                ui.label(
                                    egui::RichText::new(format!("^{shortcut}"))
                                        .size(10.5)
                                        .color(p.text_muted),
                                );
                            }
                        });
                    });
                })
                .response
                .interact(egui::Sense::click());

            if resp.clicked() {
                self.tab = t;
            }
            ui.add_space(2.0);
        }

        ui.with_layout(egui::Layout::bottom_up(egui::Align::LEFT), |ui| {
            ui.add_space(8.0);
            ui.horizontal(|ui| {
                let save_label = if self.vault_dirty_since.is_some() || self.save_in_flight {
                    "Save Vault*"
                } else {
                    "Save Vault"
                };
                if ui.button(save_label).clicked() && self.persist_now().is_ok() {
                    self.push_log("Vault saved locally.");
                    self.set_toast("Vault saved locally.", false);
                }
                let theme_label = if self.dark_mode { "Light" } else { "Dark" };
                if ui.button(theme_label).clicked() {
                    self.dark_mode = !self.dark_mode;
                    self.palette = apply_theme(ui.ctx(), self.dark_mode);
                }
            });

            ui.add_space(4.0);
            let (s_cnt, g_cnt, b_cnt, a_cnt) = self.catalog.loaded_counts();
            let fmt_cnt = |c: Option<usize>| c.map(|n| n.to_string()).unwrap_or_else(|| "...".into());
            subcard_frame(&p).show(ui, |ui| {
                ui.set_width(ui.available_width());
                ui.label(
                    egui::RichText::new("EMBEDDED CATALOGS")
                        .size(10.0)
                        .color(p.text_muted)
                        .strong(),
                );
                ui.label(
                    egui::RichText::new(format!(
                        "{} sites  •  {} guides\n{} brokers  •  {} regulators",
                        fmt_cnt(s_cnt),
                        fmt_cnt(g_cnt),
                        fmt_cnt(b_cnt),
                        fmt_cnt(a_cnt)
                    ))
                    .size(11.0)
                    .color(p.text_muted),
                );
            });

            if self.busy {
                ui.add_space(6.0);
                let mut cancel_clicked = false;
                subcard_frame(&p).show(ui, |ui| {
                    ui.set_width(ui.available_width());
                    ui.horizontal(|ui| {
                        ui.spinner();
                        ui.label(
                            egui::RichText::new(&self.active_job)
                                .size(11.5)
                                .color(p.accent)
                                .strong(),
                        );
                    });
                    if self.progress.1 > 0 {
                        let pct =
                            (self.progress.0 as f32 / self.progress.1 as f32).clamp(0.0, 1.0);
                        ui.add(
                            egui::ProgressBar::new(pct)
                                .fill(p.accent)
                                .text(format!("{}/{}", self.progress.0, self.progress.1)),
                        );
                    }
                    ui.add_space(4.0);
                    if ui.add(danger_button("Cancel Job", &p)).clicked() {
                        cancel_clicked = true;
                    }
                });
                if cancel_clicked {
                    self.cancel_active_job();
                }
            }
        });
    }

    fn draw_corrupt_recovery_banner(&mut self, ui: &mut egui::Ui) {
        let Some((backup_path, err)) = self.corrupt_recovery.clone() else {
            return;
        };
        let p = self.palette;
        let bg = egui::Color32::from_rgba_unmultiplied(p.warning.r(), p.warning.g(), p.warning.b(), 28);
        egui::Frame::new()
            .fill(bg)
            .stroke(egui::Stroke::new(1.5, p.warning))
            .corner_radius(egui::CornerRadius::same(8))
            .inner_margin(egui::Margin::symmetric(12, 8))
            .show(ui, |ui| {
                ui.horizontal_wrapped(|ui| {
                    pill(ui, "VAULT RECOVERED", p.warning);
                    ui.label(
                        egui::RichText::new(format!(
                            "Previous vault.json could not be parsed ({err}). Your original file was safely quarantined at: {}",
                            backup_path.display()
                        ))
                        .color(p.text_primary)
                        .strong(),
                    );
                });
                ui.add_space(4.0);
                ui.horizontal(|ui| {
                    if ui.small_button("Copy Backup Path").clicked() {
                        ui.ctx().copy_text(backup_path.display().to_string());
                        self.set_toast("Copied corrupt backup path to clipboard.", false);
                    }
                    if ui.small_button("Dismiss Notice").clicked() {
                        self.corrupt_recovery = None;
                    }
                });
            });
        ui.add_space(8.0);
    }

    fn draw_toast(&mut self, ui: &mut egui::Ui) {
        if let Some((msg, is_err)) = self.toast.clone() {
            let p = self.palette;
            let col = if is_err { p.danger } else { p.success };
            let bg = egui::Color32::from_rgba_unmultiplied(col.r(), col.g(), col.b(), 24);
            egui::Frame::new()
                .fill(bg)
                .stroke(egui::Stroke::new(1.0, col))
                .corner_radius(egui::CornerRadius::same(8))
                .inner_margin(egui::Margin::symmetric(12, 7))
                .show(ui, |ui| {
                    ui.horizontal(|ui| {
                        ui.label(egui::RichText::new(msg).color(col).strong());
                        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                            if ui.small_button("Dismiss").clicked() {
                                self.toast = None;
                            }
                        });
                    });
                });
            ui.add_space(8.0);
        }
    }

    fn draw_confirm_modal(&mut self, ctx: &egui::Context) {
        let Some(pending) = self.pending_confirm.clone() else {
            return;
        };
        let p = self.palette;
        let (title, body, confirm_label, is_danger) = match &pending {
            PendingConfirm::SendSmtp(idx) => {
                let b = &self.catalog.brokers()[*idx];
                let sender = resolve_sender_email(&self.vault.smtp, &self.vault.identity);
                (
                    "Confirm SMTP Erasure Email",
                    format!(
                        "Send a real GDPR/CCPA erasure email via SMTP?\n\nTo: {} <{}>\nFrom: {}\nServer: {}:{}",
                        b.name, b.email, sender, self.vault.smtp.host, self.vault.smtp.port
                    ),
                    "Send Email",
                    false,
                )
            }
            PendingConfirm::BatchSmtp {
                indices,
                delay_secs,
            } => {
                let sender = resolve_sender_email(&self.vault.smtp, &self.vault.identity);
                (
                    "Confirm Batch SMTP Queue",
                    format!(
                        "Dispatch {} erasure emails sequentially via SMTP?\n\nFrom: {}\nServer: {}:{}\nRate limit: {}s between sends (auto-stops after {} consecutive failures).",
                        indices.len(),
                        sender,
                        self.vault.smtp.host,
                        self.vault.smtp.port,
                        delay_secs,
                        BATCH_SMTP_CIRCUIT_BREAKER
                    ),
                    "Start Batch Send",
                    false,
                )
            }
            PendingConfirm::BulkMarkDelete(indices) => (
                "Confirm Bulk Mark Delete",
                format!(
                    "Mark {} currently visible finding(s) with decision 'Delete'?",
                    indices.len()
                ),
                "Mark Delete",
                true,
            ),
            PendingConfirm::BulkMarkNotMine(indices) => (
                "Confirm Bulk Mark Not Mine",
                format!(
                    "Mark {} currently visible finding(s) as 'Not Mine' and status 'Ignored'?",
                    indices.len()
                ),
                "Mark Not Mine",
                true,
            ),
            PendingConfirm::RemoveArchive(idx) => {
                let name = self
                    .vault
                    .archives
                    .get(*idx)
                    .map(|a| a.source_name.as_str())
                    .unwrap_or("archive");
                (
                    "Confirm Remove Archive",
                    format!("Remove connected archive '{name}' from your local vault?"),
                    "Remove Archive",
                    true,
                )
            }
            PendingConfirm::DeleteFinding { platform, .. } => (
                "Confirm Delete Finding",
                format!("Permanently remove finding '{platform}' from your local vault?"),
                "Delete Finding",
                true,
            ),
        };

        let mut confirmed = false;
        let mut cancelled = false;
        egui::Window::new(title)
            .collapsible(false)
            .resizable(false)
            .anchor(egui::Align2::CENTER_CENTER, [0.0, 0.0])
            .show(ctx, |ui| {
                ui.set_min_width(360.0);
                ui.label(body);
                ui.add_space(10.0);
                ui.horizontal(|ui| {
                    let btn = if is_danger {
                        danger_button(confirm_label, &p)
                    } else {
                        accent_button(confirm_label, &p)
                    };
                    if ui.add(btn).clicked() {
                        confirmed = true;
                    }
                    if ui.button("Cancel").clicked() {
                        cancelled = true;
                    }
                });
            });

        if cancelled {
            self.pending_confirm = None;
        } else if confirmed {
            self.pending_confirm = None;
            match pending {
                PendingConfirm::SendSmtp(idx) => {
                    self.launch_single_broker_smtp(ctx, idx);
                }
                PendingConfirm::BatchSmtp {
                    indices,
                    delay_secs,
                } => {
                    self.launch_batch_broker_smtp(ctx, indices, delay_secs);
                }
                PendingConfirm::BulkMarkDelete(indices) => {
                    let mut updated = 0usize;
                    for idx in indices {
                        if let Some(f) = self.vault.findings.get_mut(idx) {
                            f.decision = Decision::Delete;
                            updated += 1;
                        }
                    }
                    self.bump_vault();
                    self.schedule_save();
                    self.set_toast(format!("Marked {updated} finding(s) for deletion."), false);
                }
                PendingConfirm::BulkMarkNotMine(indices) => {
                    let mut updated = 0usize;
                    for idx in indices {
                        if let Some(f) = self.vault.findings.get_mut(idx) {
                            f.decision = Decision::NotMine;
                            f.status = ItemStatus::Ignored;
                            updated += 1;
                        }
                    }
                    self.bump_vault();
                    self.schedule_save();
                    self.set_toast(format!("Marked {updated} finding(s) as Not Mine."), false);
                }
                PendingConfirm::RemoveArchive(idx) => {
                    if idx < self.vault.archives.len() {
                        self.vault.archives.remove(idx);
                        self.selected_archive_idx = self
                            .selected_archive_idx
                            .min(self.vault.archives.len().saturating_sub(1));
                        self.bump_vault();
                        self.schedule_save();
                        self.set_toast("Removed archive from vault.", false);
                    }
                }
                PendingConfirm::DeleteFinding { id, platform } => {
                    if delete_finding_by_id(&mut self.vault, &id) {
                        self.bump_vault();
                        self.schedule_save();
                        self.set_toast(format!("Deleted finding '{platform}'."), false);
                    }
                }
            }
        }
    }

    fn draw_add_finding_modal(&mut self, ctx: &egui::Context) {
        if !self.add_finding.open {
            return;
        }
        let p = self.palette;
        let mut submit = false;
        let mut close = false;
        egui::Window::new("Add Manual Finding")
            .collapsible(false)
            .resizable(false)
            .anchor(egui::Align2::CENTER_CENTER, [0.0, 0.0])
            .show(ctx, |ui| {
                ui.set_min_width(380.0);
                egui::Grid::new("add_finding_grid")
                    .num_columns(2)
                    .spacing([10.0, 6.0])
                    .show(ui, |ui| {
                        ui.label("Type:");
                        egui::ComboBox::from_id_salt("add_finding_kind")
                            .selected_text(self.add_finding.kind.label())
                            .show_ui(ui, |ui| {
                                for k in FindingKind::all() {
                                    ui.selectable_value(
                                        &mut self.add_finding.kind,
                                        k.clone(),
                                        k.label(),
                                    );
                                }
                            });
                        ui.end_row();
                        ui.label("Identifier:");
                        ui.add(
                            egui::TextEdit::singleline(&mut self.add_finding.identifier)
                                .hint_text("username or email"),
                        );
                        ui.end_row();
                        ui.label("Platform:");
                        ui.add(
                            egui::TextEdit::singleline(&mut self.add_finding.platform)
                                .hint_text("e.g. Reddit, ExampleSite"),
                        );
                        ui.end_row();
                        ui.label("URL (optional):");
                        ui.add(
                            egui::TextEdit::singleline(&mut self.add_finding.url)
                                .hint_text("https://..."),
                        );
                        ui.end_row();
                        ui.label("Notes:");
                        ui.add(
                            egui::TextEdit::singleline(&mut self.add_finding.metadata)
                                .hint_text("Context or notes"),
                        );
                        ui.end_row();
                    });
                ui.checkbox(&mut self.add_finding.is_nsfw, "Adult / NSFW site");
                ui.add_space(8.0);
                ui.horizontal(|ui| {
                    if ui.add(accent_button("Add to Vault", &p)).clicked() {
                        submit = true;
                    }
                    if ui.button("Cancel").clicked() {
                        close = true;
                    }
                });
            });

        if close {
            self.add_finding.open = false;
        } else if submit {
            match add_manual_finding(
                &mut self.vault,
                &self.catalog,
                self.add_finding.kind.clone(),
                &self.add_finding.identifier,
                &self.add_finding.platform,
                &self.add_finding.url,
                &self.add_finding.metadata,
                self.add_finding.is_nsfw,
            ) {
                Ok(f) => {
                    let msg = format!("Added manual finding: {} ({})", f.platform, f.identifier);
                    self.push_log(&msg);
                    self.set_toast(msg, false);
                    self.add_finding = AddFindingDraft::default();
                    self.bump_vault();
                    self.schedule_save();
                }
                Err(e) => {
                    self.set_toast(format!("Cannot add finding: {e}"), true);
                }
            }
        }
    }

    fn draw_dashboard(&mut self, ui: &mut egui::Ui) {
        let p = self.palette;
        self.cache.ensure_vault_metrics(&self.vault, self.vault_version);
        let risk = self.cache.risk_summary.clone();
        let kind_counts = self.cache.kind_counts;
        let total_valid = self.cache.valid_findings_total;
        section_header(
            ui,
            &p,
            "Privacy Exposure Dashboard",
            "Local-first command center for your digital footprint, breach audits, and data-broker removals.",
        );

        let score_color = if risk.score >= 70 {
            p.danger
        } else if risk.score >= 35 {
            p.warning
        } else {
            p.success
        };

        card_frame(&p).show(ui, |ui| {
            ui.horizontal(|ui| {
                ui.vertical(|ui| {
                    ui.horizontal(|ui| {
                        ui.label(
                            egui::RichText::new(format!("{}/100", risk.score))
                                .size(36.0)
                                .color(score_color)
                                .strong(),
                        );
                        ui.add_space(6.0);
                        pill(ui, risk.tier, score_color);
                    });
                    ui.label(
                        egui::RichText::new("Overall Exposure Risk Score")
                            .size(13.0)
                            .color(p.text_muted),
                    );
                });

                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    if ui.button("Open Vault").clicked() {
                        self.tab = Tab::FootprintVault;
                    }
                    if ui.button("Offline Plan").clicked() {
                        self.vault.ai_narrative = generate_offline_ai_summary(&self.vault);
                        self.cache.narrative_dirty_since = None;
                        self.bump_narrative();
                        self.schedule_save();
                        self.tab = Tab::AiReport;
                    }
                    if ui
                        .add_enabled(!self.busy, egui::Button::new("Email & Breach Audit"))
                        .clicked()
                    {
                        self.launch_email_breach_scan(ui.ctx());
                    }
                    if ui
                        .add_enabled(!self.busy, accent_button("Quick Scan Top 500", &p))
                        .clicked()
                    {
                        self.scan_opts.preset = ScanPreset::QuickTop500;
                        self.launch_username_scan(ui.ctx());
                    }
                });
            });
            ui.add_space(8.0);
            ui.add(
                egui::ProgressBar::new(risk.score as f32 / 100.0)
                    .fill(score_color)
                    .desired_height(10.0),
            );
        });

        ui.add_space(10.0);

        ui.columns(4, |cols| {
            Self::kpi_card(
                &mut cols[0],
                &p,
                "OPEN TRACES",
                &risk.open_total.to_string(),
                &format!("{} high confidence", risk.high_risk_open),
                p.info,
            );
            Self::kpi_card(
                &mut cols[1],
                &p,
                "BREACHES & RISK",
                &risk.breaches_open.to_string(),
                &format!("{} adult/NSFW open", risk.nsfw_open),
                if risk.breaches_open > 0 || risk.nsfw_open > 0 {
                    p.danger
                } else {
                    p.success
                },
            );
            Self::kpi_card(
                &mut cols[2],
                &p,
                "TRIAGE & DELETIONS",
                &format!("{}/{}", risk.triage_done, risk.triage_total),
                &format!("{} confirmed deleted", risk.deleted_count),
                p.success,
            );
            Self::kpi_card(
                &mut cols[3],
                &p,
                "DATA BROKERS",
                &format!("{} emailed", risk.brokers_emailed),
                &format!(
                    "{} deleted • {} pending",
                    risk.brokers_deleted, risk.brokers_pending
                ),
                p.accent,
            );
        });

        if !self.vault.scan_history.is_empty() {
            ui.add_space(10.0);
            card_frame(&p).show(ui, |ui| {
                ui.horizontal_wrapped(|ui| {
                    ui.label(
                        egui::RichText::new("Exposure Timeline")
                            .size(14.0)
                            .strong(),
                    );
                    ui.label(
                        egui::RichText::new(format!(
                            "{} snapshot(s)",
                            self.vault.scan_history.len()
                        ))
                        .size(11.5)
                        .color(p.text_muted),
                    );
                    if !self.cache.delta_new_ids.is_empty() {
                        pill(
                            ui,
                            &format!("+{} New", self.cache.delta_new_ids.len()),
                            p.info,
                        );
                    }
                    if self.cache.delta_resolved_count > 0 {
                        pill(
                            ui,
                            &format!("-{} Resolved", self.cache.delta_resolved_count),
                            p.success,
                        );
                    }
                    if !self.cache.delta_reappeared_ids.is_empty() {
                        pill(
                            ui,
                            &format!("!{} Reappeared", self.cache.delta_reappeared_ids.len()),
                            p.danger,
                        );
                    }
                });
                ui.add_space(6.0);
                let desired = egui::vec2(ui.available_width().max(120.0), 56.0);
                let (rect, _resp) = ui.allocate_exact_size(desired, egui::Sense::hover());
                let painter = ui.painter_at(rect);
                painter.rect_filled(rect, 4.0, p.bg_canvas);

                let hist = &self.vault.scan_history;
                let n = hist.len();
                let mut pts = Vec::with_capacity(n);
                let pad_x = 8.0;
                let pad_y = 8.0;
                let inner_w = (rect.width() - pad_x * 2.0).max(1.0);
                let inner_h = (rect.height() - pad_y * 2.0).max(1.0);
                for (i, snap) in hist.iter().enumerate() {
                    let x = if n == 1 {
                        rect.left() + pad_x + inner_w * 0.5
                    } else {
                        rect.left() + pad_x + (i as f32 / (n - 1) as f32) * inner_w
                    };
                    let y_norm = (snap.overall_score.min(100) as f32) / 100.0;
                    let y = rect.bottom() - pad_y - y_norm * inner_h;
                    pts.push(egui::pos2(x, y));
                }
                if pts.len() >= 2 {
                    painter.add(egui::Shape::line(
                        pts.clone(),
                        egui::Stroke::new(2.0, p.accent),
                    ));
                }
                for pt in &pts {
                    painter.circle_filled(*pt, 3.0, score_color);
                }
            });
        }

        ui.add_space(10.0);

        ui.columns(2, |cols| {
            card_frame(&p).show(&mut cols[0], |ui| {
                ui.label(
                    egui::RichText::new("Footprint Breakdown by Source")
                        .size(14.5)
                        .strong(),
                );
                ui.add_space(6.0);
                for kind in FindingKind::all() {
                    let count = kind_counts[finding_kind_index(kind)];
                    let frac = count as f32 / total_valid as f32;
                    let col = match kind {
                        FindingKind::Breach => p.danger,
                        FindingKind::Username => p.accent,
                        FindingKind::Email => p.info,
                        FindingKind::InboxSignup => p.warning,
                        FindingKind::ArchiveAccount => p.success,
                        FindingKind::WebTrace => p.text_muted,
                    };
                    ui.horizontal(|ui| {
                        ui.label(egui::RichText::new(kind.label()).size(12.5));
                        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                            ui.label(egui::RichText::new(format!("{count}")).color(col).strong());
                        });
                    });
                    ui.add(egui::ProgressBar::new(frac).fill(col).desired_height(6.0));
                    ui.add_space(4.0);
                }

                ui.add_space(6.0);
                ui.separator();
                ui.horizontal(|ui| {
                    ui.label(
                        egui::RichText::new(format!(
                            "Vault: {} handles • {} emails • {} archives",
                            self.vault.identity.usernames.len(),
                            self.vault.identity.emails.len(),
                            self.vault.archives.len()
                        ))
                        .size(11.5)
                        .color(p.text_muted),
                    );
                });
            });

            card_frame(&p).show(&mut cols[1], |ui| {
                ui.horizontal(|ui| {
                    ui.label(egui::RichText::new("Live Activity Log").size(14.5).strong());
                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                        if ui.small_button("Clear").clicked() {
                            self.logs.clear();
                        }
                    });
                });
                ui.add_space(6.0);
                egui::ScrollArea::vertical()
                    .id_salt("dash_log_scroll")
                    .max_height(280.0)
                    .show(ui, |ui| {
                        if self.logs.is_empty() {
                            ui.label(
                                egui::RichText::new("No activity yet.")
                                    .color(p.text_muted)
                                    .italics(),
                            );
                        }
                        for line in self.logs.iter().rev() {
                            ui.label(
                                egui::RichText::new(line)
                                    .monospace()
                                    .size(11.5)
                                    .color(p.text_muted),
                            );
                        }
                    });
            });
        });
    }

    fn kpi_card(
        ui: &mut egui::Ui,
        p: &Palette,
        title: &str,
        value: &str,
        sub: &str,
        accent: egui::Color32,
    ) {
        card_frame(p).show(ui, |ui| {
            ui.set_width(ui.available_width());
            ui.label(
                egui::RichText::new(title)
                    .size(10.5)
                    .color(p.text_muted)
                    .strong(),
            );
            ui.add_space(3.0);
            ui.label(egui::RichText::new(value).size(24.0).color(accent).strong());
            ui.label(egui::RichText::new(sub).size(11.5).color(p.text_muted));
        });
    }

    fn draw_identity_scan(&mut self, ui: &mut egui::Ui) {
        let p = self.palette;
        section_header(
            ui,
            &p,
            "Identity Profile & Discovery Scanner",
            "All identifiers stay strictly in your local vault JSON — nothing is ever uploaded.",
        );

        egui::ScrollArea::vertical().show(ui, |ui| {
            ui.columns(2, |cols| {
                card_frame(&p).show(&mut cols[0], |ui| {
                    ui.label(egui::RichText::new("Target Identifiers").size(15.0).strong());
                    ui.add_space(6.0);

                    let mut id_changed = false;
                    id_changed |= Self::edit_tag_list(
                        ui,
                        &p,
                        "Usernames / Handles",
                        "e.g. yourhandle",
                        &mut self.vault.identity.usernames,
                        &mut self.new_username,
                    );
                    ui.add_space(8.0);
                    id_changed |= Self::edit_tag_list(
                        ui,
                        &p,
                        "Email Addresses",
                        "e.g. you@example.com",
                        &mut self.vault.identity.emails,
                        &mut self.new_email,
                    );
                    ui.add_space(8.0);
                    id_changed |= Self::edit_tag_list(
                        ui,
                        &p,
                        "Full Names / Aliases",
                        "e.g. Alex Rivera",
                        &mut self.vault.identity.full_names,
                        &mut self.new_name,
                    );
                    ui.add_space(8.0);
                    id_changed |= Self::edit_tag_list(
                        ui,
                        &p,
                        "Phone Numbers",
                        "e.g. +1 555 010 2020",
                        &mut self.vault.identity.phones,
                        &mut self.new_phone,
                    );
                    ui.add_space(10.0);
                    ui.separator();
                    ui.add_space(6.0);

                    egui::Grid::new("geo_grid")
                        .num_columns(2)
                        .spacing([12.0, 8.0])
                        .show(ui, |ui| {
                            ui.label("Country / Jurisdiction:");
                            if ui
                                .add(
                                    egui::TextEdit::singleline(&mut self.vault.identity.country)
                                        .hint_text("United States, Germany, UK, India..."),
                                )
                                .changed()
                            {
                                id_changed = true;
                            }
                            ui.end_row();
                            ui.label("State / Region:");
                            if ui
                                .add(
                                    egui::TextEdit::singleline(
                                        &mut self.vault.identity.state_region,
                                    )
                                    .hint_text("California, Colorado, Bavaria..."),
                                )
                                .changed()
                            {
                                id_changed = true;
                            }
                            ui.end_row();
                        });

                    if id_changed {
                        self.bump_identity();
                        self.schedule_save();
                    }

                    if let Some(auth) = self.catalog.find_authority_for_location(
                        &self.vault.identity.country,
                        &self.vault.identity.state_region,
                    ) {
                        ui.add_space(6.0);
                        subcard_frame(&p).show(ui, |ui| {
                            ui.label(
                                egui::RichText::new(format!(
                                    "Matched Regulator: {} ({}) — {}",
                                    auth.authority, auth.acronym, auth.law
                                ))
                                .size(11.5)
                                .color(p.accent),
                            );
                        });
                    }
                });

                card_frame(&p).show(&mut cols[1], |ui| {
                    ui.label(egui::RichText::new("Scan Preset & Engine").size(15.0).strong());
                    ui.add_space(6.0);

                    for preset in ScanPreset::all() {
                        let selected = self.scan_opts.preset == *preset;
                        let frame = if selected {
                            egui::Frame::new()
                                .fill(p.accent_soft)
                                .stroke(egui::Stroke::new(1.2, p.accent))
                                .corner_radius(egui::CornerRadius::same(8))
                                .inner_margin(egui::Margin::symmetric(10, 7))
                        } else {
                            subcard_frame(&p)
                        };
                        let resp = frame
                            .show(ui, |ui| {
                                ui.set_width(ui.available_width());
                                ui.label(
                                    egui::RichText::new(preset.label())
                                        .color(if selected { p.accent } else { p.text_primary })
                                        .strong(),
                                );
                                ui.label(
                                    egui::RichText::new(preset.description())
                                        .size(11.5)
                                        .color(p.text_muted),
                                );
                            })
                            .response
                            .interact(egui::Sense::click());
                        if resp.clicked() {
                            self.scan_opts.preset = *preset;
                        }
                        ui.add_space(4.0);
                    }

                    ui.add_space(6.0);
                    ui.checkbox(&mut self.scan_opts.include_nsfw, "Include Adult / NSFW sites");
                    ui.checkbox(
                        &mut self.scan_opts.permute_handles,
                        "Permute handle variants (e.g. handle2026 -> handle_2026)",
                    );
                    ui.checkbox(
                        &mut self.scan_opts.verify_false_positives,
                        "Auto-verify against dummy handle (filters false positives)",
                    );

                    ui.add_space(6.0);
                    egui::Grid::new("scan_tune_grid")
                        .num_columns(2)
                        .spacing([12.0, 6.0])
                        .show(ui, |ui| {
                            ui.label("Concurrency:");
                            ui.add(egui::Slider::new(&mut self.scan_opts.concurrency, 8..=150));
                            ui.end_row();
                            ui.label("HTTP Timeout (s):");
                            ui.add(egui::Slider::new(&mut self.scan_opts.timeout_secs, 3..=20));
                            ui.end_row();
                        });

                    let est_sites = self
                        .cache
                        .estimated_site_count(&self.catalog, &self.scan_opts);
                    let est_total = est_sites * self.vault.identity.usernames.len().max(1);
                    ui.add_space(4.0);
                    ui.label(
                        egui::RichText::new(format!(
                            "Estimated probes: {} sites × {} handle(s) = {} checks",
                            est_sites,
                            self.vault.identity.usernames.len(),
                            est_total
                        ))
                        .size(11.5)
                        .color(p.text_muted),
                    );

                    ui.add_space(10.0);
                    ui.horizontal(|ui| {
                        if ui
                            .add_enabled(!self.busy, accent_button("Run Username Scan", &p))
                            .clicked()
                        {
                            self.schedule_save();
                            self.launch_username_scan(ui.ctx());
                        }
                        if ui
                            .add_enabled(!self.busy, egui::Button::new("Run Email & Breach Scan"))
                            .clicked()
                        {
                            self.schedule_save();
                            self.launch_email_breach_scan(ui.ctx());
                        }
                        if self.busy && ui.add(danger_button("Cancel", &p)).clicked() {
                            self.cancel_active_job();
                        }
                    });
                });
            });
        });
    }

    fn edit_tag_list(
        ui: &mut egui::Ui,
        p: &Palette,
        label: &str,
        hint: &str,
        items: &mut Vec<String>,
        draft: &mut String,
    ) -> bool {
        let mut modified = false;
        ui.label(
            egui::RichText::new(label)
                .size(12.5)
                .color(p.text_muted)
                .strong(),
        );
        ui.horizontal_wrapped(|ui| {
            let mut remove_idx = None;
            for (i, item) in items.iter().enumerate() {
                if ui.small_button(format!("{item}  ×")).clicked() {
                    remove_idx = Some(i);
                }
            }
            if let Some(i) = remove_idx {
                items.remove(i);
                modified = true;
            }
        });
        ui.horizontal(|ui| {
            let resp = ui.add(
                egui::TextEdit::singleline(draft)
                    .hint_text(hint)
                    .desired_width(240.0),
            );
            let enter = resp.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter));
            if (ui.button("Add").clicked() || enter) && !draft.trim().is_empty() {
                let val = draft.trim().to_string();
                if !items.contains(&val) {
                    items.push(val);
                    modified = true;
                }
                draft.clear();
            }
        });
        modified
    }

    fn draw_vault(&mut self, ui: &mut egui::Ui) {
        let p = self.palette;
        section_header(
            ui,
            &p,
            "Footprint Vault & Deletion Triage",
            "Filter, triage, verify deletions, and track every discovered account, email registration, breach, and archive login.",
        );

        card_frame(&p).show(ui, |ui| {
            ui.horizontal_wrapped(|ui| {
                ui.add(
                    egui::TextEdit::singleline(&mut self.vault_search)
                        .hint_text("Search platform, domain, handle, metadata...")
                        .desired_width(240.0),
                );

                egui::ComboBox::from_id_salt("conf_filter")
                    .selected_text(
                        self.filter_conf
                            .as_ref()
                            .map(|c| c.label())
                            .unwrap_or("All Confidence"),
                    )
                    .show_ui(ui, |ui| {
                        ui.selectable_value(&mut self.filter_conf, None, "All Confidence");
                        for c in [Confidence::High, Confidence::Medium, Confidence::Low] {
                            ui.selectable_value(&mut self.filter_conf, Some(c.clone()), c.label());
                        }
                    });

                egui::ComboBox::from_id_salt("kind_filter")
                    .selected_text(
                        self.filter_kind
                            .as_ref()
                            .map(|k| k.label())
                            .unwrap_or("All Types"),
                    )
                    .show_ui(ui, |ui| {
                        ui.selectable_value(&mut self.filter_kind, None, "All Types");
                        for k in FindingKind::all() {
                            ui.selectable_value(&mut self.filter_kind, Some(k.clone()), k.label());
                        }
                    });

                egui::ComboBox::from_id_salt("dec_filter")
                    .selected_text(
                        self.filter_decision
                            .as_ref()
                            .map(|d| d.label())
                            .unwrap_or("All Decisions"),
                    )
                    .show_ui(ui, |ui| {
                        ui.selectable_value(&mut self.filter_decision, None, "All Decisions");
                        for d in Decision::all() {
                            ui.selectable_value(
                                &mut self.filter_decision,
                                Some(d.clone()),
                                d.label(),
                            );
                        }
                    });

                egui::ComboBox::from_id_salt("status_filter")
                    .selected_text(
                        self.filter_status
                            .as_ref()
                            .map(|s| s.label())
                            .unwrap_or("All Status"),
                    )
                    .show_ui(ui, |ui| {
                        ui.selectable_value(&mut self.filter_status, None, "All Status");
                        for s in ItemStatus::all() {
                            ui.selectable_value(
                                &mut self.filter_status,
                                Some(s.clone()),
                                s.label(),
                            );
                        }
                    });

                egui::ComboBox::from_id_salt("vault_sort")
                    .selected_text(format!("Sort: {}", self.vault_sort.label()))
                    .show_ui(ui, |ui| {
                        for s in [
                            VaultSort::Confidence,
                            VaultSort::PlatformAsc,
                            VaultSort::Difficulty,
                            VaultSort::Status,
                        ] {
                            ui.selectable_value(&mut self.vault_sort, s, s.label());
                        }
                    });
            });

            ui.add_space(4.0);
            ui.horizontal_wrapped(|ui| {
                ui.checkbox(&mut self.hide_false_positives, "Hide False Positives");
                ui.checkbox(&mut self.only_open_items, "Open Items Only");
                ui.checkbox(&mut self.only_nsfw, "NSFW Only");
                ui.checkbox(&mut self.only_has_guide, "Has Deletion Guide");
                ui.checkbox(&mut self.only_delta, "Delta Only");
                if ui.small_button("Reset Filters").clicked() {
                    self.vault_search.clear();
                    self.filter_conf = None;
                    self.filter_kind = None;
                    self.filter_decision = None;
                    self.filter_status = None;
                    self.only_open_items = false;
                    self.only_nsfw = false;
                    self.only_has_guide = false;
                    self.only_delta = false;
                }
            });
        });

        self.cache.ensure_vault_filtered(
            &self.vault,
            self.vault_version,
            &self.vault_search,
            &self.filter_conf,
            &self.filter_kind,
            &self.filter_decision,
            &self.filter_status,
            self.vault_sort,
            self.hide_false_positives,
            self.only_open_items,
            self.only_nsfw,
            self.only_has_guide,
            self.only_delta,
        );
        let visible_count = self.cache.vault_filtered.len();

        ui.add_space(6.0);
        let mut export_csv_requested = false;
        let mut verify_marked_requested = false;
        ui.horizontal_wrapped(|ui| {
            ui.label(
                egui::RichText::new(format!(
                    "Showing {} of {} findings",
                    visible_count,
                    self.vault.findings.len()
                ))
                .color(p.text_muted)
                .strong(),
            );
            ui.separator();
            if ui.add(accent_button("+ Add Finding", &p)).clicked() {
                self.add_finding.open = true;
            }
            if ui
                .add_enabled(!self.busy, egui::Button::new("Re-verify Marked"))
                .clicked()
            {
                verify_marked_requested = true;
            }
            ui.separator();
            ui.label(egui::RichText::new("Bulk:").size(11.5).color(p.text_muted));
            if ui
                .add_enabled(visible_count > 0, egui::Button::new("Mark Visible Delete"))
                .clicked()
            {
                self.pending_confirm = Some(PendingConfirm::BulkMarkDelete(
                    self.cache.vault_filtered.clone(),
                ));
            }
            if ui
                .add_enabled(
                    visible_count > 0,
                    egui::Button::new("Mark Visible Not Mine"),
                )
                .clicked()
            {
                self.pending_confirm = Some(PendingConfirm::BulkMarkNotMine(
                    self.cache.vault_filtered.clone(),
                ));
            }
            if ui.small_button("Export Filtered CSV").clicked() {
                export_csv_requested = true;
            }
        });

        if verify_marked_requested {
            let targets: Vec<Finding> = self
                .vault
                .findings
                .iter()
                .filter(|f| {
                    f.decision == Decision::Delete
                        && f.status != ItemStatus::Deleted
                        && !f.url.trim().is_empty()
                })
                .cloned()
                .collect();
            if targets.is_empty() {
                self.set_toast(
                    "No open findings marked 'Delete' with a URL to verify.",
                    true,
                );
            } else {
                self.launch_verification(ui.ctx(), targets);
            }
        }

        if export_csv_requested
            && let Some(path) = rfd::FileDialog::new()
                .set_file_name("fxckprivicy_guard_findings.csv")
                .save_file()
        {
            let refs: Vec<&Finding> = self
                .cache
                .vault_filtered
                .iter()
                .map(|&i| &self.vault.findings[i])
                .collect();
            let csv = render_csv_findings(&refs);
            if let Err(e) = write_private_atomic(&path, csv.as_bytes()) {
                self.set_toast(format!("CSV export failed: {e}"), true);
            } else {
                let msg = format!("Exported {} rows to {}", refs.len(), path.display());
                self.push_log(&msg);
                self.set_toast(msg, false);
            }
        }

        ui.add_space(6.0);
        let mut changed = false;
        let mut pending_open: Option<String> = None;
        let mut verify_single: Option<Finding> = None;
        let mut delete_single: Option<(String, String)> = None;

        if visible_count == 0 {
            card_frame(&p).show(ui, |ui| {
                ui.label(
                    egui::RichText::new(
                        "No findings match the current filters. Run a scan, add manually, or import a browser CSV to populate your vault.",
                    )
                    .color(p.text_muted),
                );
            });
        } else {
            let indices = &self.cache.vault_filtered;
            let delta_new = &self.cache.delta_new_ids;
            let delta_reappeared = &self.cache.delta_reappeared_ids;
            let findings = &mut self.vault.findings;
            let busy = self.busy;
            egui::ScrollArea::vertical()
                .id_salt("vault_scroll")
                .auto_shrink([false, false])
                .show_rows(ui, VAULT_ROW_HEIGHT, indices.len(), |ui, row_range| {
                    for row_idx in row_range {
                        let idx = indices[row_idx];
                        let f = &mut findings[idx];
                        let is_new = delta_new.contains(&f.id);
                        let is_reappeared = delta_reappeared.contains(&f.id);
                        ui.allocate_ui_with_layout(
                            egui::vec2(ui.available_width(), VAULT_ROW_HEIGHT - 4.0),
                            egui::Layout::top_down(egui::Align::LEFT),
                            |ui| {
                                card_frame(&p).show(ui, |ui| {
                                    ui.set_width(ui.available_width());
                                    ui.horizontal_wrapped(|ui| {
                                        let badge_col = match f.confidence {
                                            Confidence::High => p.danger,
                                            Confidence::Medium => p.warning,
                                            _ => p.text_muted,
                                        };
                                        pill(ui, f.confidence.label(), badge_col);
                                        pill(ui, f.kind.label(), p.info);
                                        if f.is_nsfw {
                                            pill(ui, "NSFW", p.danger);
                                        }
                                        if is_reappeared {
                                            pill(ui, "Reappeared", p.danger);
                                        } else if is_new {
                                            pill(ui, "New", p.accent);
                                        }
                                        if let Some(vs) = &f.verification_status {
                                            let vcol = match vs {
                                                VerificationStatus::VerifiedGone => p.success,
                                                VerificationStatus::StillPresent => p.danger,
                                                VerificationStatus::ProbeError => p.warning,
                                            };
                                            pill(ui, vs.label(), vcol);
                                        }

                                        ui.label(
                                            egui::RichText::new(&f.platform).size(14.0).strong(),
                                        );
                                        ui.label(
                                            egui::RichText::new(&f.identifier)
                                                .monospace()
                                                .color(p.accent),
                                        );
                                        if !f.domain.is_empty() {
                                            ui.label(
                                                egui::RichText::new(format!("({})", f.domain))
                                                    .size(11.5)
                                                    .color(p.text_muted),
                                            );
                                        }

                                        ui.with_layout(
                                            egui::Layout::right_to_left(egui::Align::Center),
                                            |ui| {
                                                if ui.small_button("Delete").clicked() {
                                                    delete_single =
                                                        Some((f.id.clone(), f.platform.clone()));
                                                }
                                                egui::ComboBox::from_id_salt(format!(
                                                    "st_{}",
                                                    f.id
                                                ))
                                                .width(92.0)
                                                .selected_text(f.status.label())
                                                .show_ui(ui, |ui| {
                                                    for s in ItemStatus::all() {
                                                        if ui
                                                            .selectable_value(
                                                                &mut f.status,
                                                                s.clone(),
                                                                s.label(),
                                                            )
                                                            .changed()
                                                        {
                                                            changed = true;
                                                        }
                                                    }
                                                });

                                                egui::ComboBox::from_id_salt(format!(
                                                    "dec_{}",
                                                    f.id
                                                ))
                                                .width(110.0)
                                                .selected_text(f.decision.label())
                                                .show_ui(ui, |ui| {
                                                    for d in Decision::all() {
                                                        if ui
                                                            .selectable_value(
                                                                &mut f.decision,
                                                                d.clone(),
                                                                d.label(),
                                                            )
                                                            .changed()
                                                        {
                                                            changed = true;
                                                        }
                                                    }
                                                });
                                            },
                                        );
                                    });

                                    ui.add_space(4.0);
                                    ui.horizontal_wrapped(|ui| {
                                        if !f.url.is_empty()
                                            && ui.small_button("Open Trace").clicked()
                                        {
                                            pending_open = Some(f.url.clone());
                                        }
                                        if !f.url.is_empty()
                                            && ui.small_button("Copy URL").clicked()
                                        {
                                            ui.ctx().copy_text(f.url.clone());
                                        }
                                        if !f.url.is_empty()
                                            && ui
                                                .add_enabled(!busy, egui::Button::new("Re-verify").small())
                                                .clicked()
                                        {
                                            verify_single = Some(f.clone());
                                        }
                                        if !f.deletion_url.is_empty()
                                            && ui
                                                .small_button(format!(
                                                    "Delete Guide ({})",
                                                    f.difficulty
                                                ))
                                                .clicked()
                                        {
                                            pending_open = Some(f.deletion_url.clone());
                                        }
                                        if !f.export_url.is_empty()
                                            && ui.small_button("Export Data").clicked()
                                        {
                                            pending_open = Some(f.export_url.clone());
                                        }
                                        if !f.deactivate_url.is_empty()
                                            && ui.small_button("Deactivate").clicked()
                                        {
                                            pending_open = Some(f.deactivate_url.clone());
                                        }
                                        if !f.discovered_at.is_empty() {
                                            ui.label(
                                                egui::RichText::new(format!(
                                                    "Seen {}",
                                                    f.discovered_at
                                                ))
                                                .size(11.0)
                                                .color(p.text_muted),
                                            );
                                        }
                                    });

                                    if !f.metadata.is_empty() || !f.deletion_notes.is_empty() {
                                        ui.add_space(2.0);
                                        let note_line = if f.deletion_notes.is_empty() {
                                            f.metadata.clone()
                                        } else if f.metadata.is_empty() {
                                            format!("Guide: {}", f.deletion_notes)
                                        } else {
                                            format!(
                                                "{}  •  Guide: {}",
                                                f.metadata, f.deletion_notes
                                            )
                                        };
                                        ui.add(
                                            egui::Label::new(
                                                egui::RichText::new(note_line)
                                                    .size(11.5)
                                                    .color(p.text_muted),
                                            )
                                            .truncate(),
                                        );
                                    }
                                });
                            },
                        );
                        ui.add_space(4.0);
                    }
                });
        }
        if let Some(url) = pending_open {
            self.open_external_url(&url, false);
        }
        if let Some(f) = verify_single {
            self.launch_verification(ui.ctx(), vec![f]);
        }
        if let Some((id, platform)) = delete_single {
            self.pending_confirm = Some(PendingConfirm::DeleteFinding { id, platform });
        }
        if changed {
            self.bump_vault();
            self.schedule_save();
        }
    }

    fn draw_data_explorer(&mut self, ui: &mut egui::Ui) {
        let p = self.palette;
        section_header(
            ui,
            &p,
            "Inbox & Personal Data Explorer",
            "Discover forgotten signups via read-only IMAP or inspect local Takeout / Meta / Discord / Browser exports.",
        );

        egui::ScrollArea::vertical().show(ui, |ui| {
            card_frame(&p).show(ui, |ui| {
                ui.horizontal(|ui| {
                    ui.label(
                        egui::RichText::new("Read-Only IMAP Inbox Signup Discovery")
                            .size(15.0)
                            .strong(),
                    );
                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                        pill(ui, "EXAMINE + BODY.PEEK", p.success);
                    });
                });
                ui.label(
                    egui::RichText::new(
                        "Connects locally over TLS without modifying read flags. Use an App Password.",
                    )
                    .size(12.0)
                    .color(p.text_muted),
                );
                ui.add_space(6.0);
                ui.horizontal_wrapped(|ui| {
                    ui.label(egui::RichText::new("Presets:").size(11.5).color(p.text_muted));
                    for (name, host, port) in [
                        ("Gmail", "imap.gmail.com", 993u16),
                        ("Outlook", "outlook.office365.com", 993u16),
                        ("Yahoo", "imap.mail.yahoo.com", 993u16),
                        ("iCloud", "imap.mail.me.com", 993u16),
                        ("Fastmail", "imap.fastmail.com", 993u16),
                    ] {
                        if ui.small_button(name).clicked() {
                            self.vault.imap.host = host.to_string();
                            self.vault.imap.port = port;
                        }
                    }
                });
                ui.add_space(6.0);
                egui::Grid::new("imap_grid")
                    .num_columns(2)
                    .spacing([12.0, 6.0])
                    .show(ui, |ui| {
                        ui.label("IMAP Host:");
                        ui.text_edit_singleline(&mut self.vault.imap.host);
                        ui.end_row();
                        ui.label("Port:");
                        ui.add(egui::DragValue::new(&mut self.vault.imap.port));
                        ui.end_row();
                        ui.label("Email:");
                        ui.text_edit_singleline(&mut self.vault.imap.username);
                        ui.end_row();
                        ui.label("App Password:");
                        ui.add(
                            egui::TextEdit::singleline(&mut self.vault.imap.password)
                                .password(true),
                        );
                        ui.end_row();
                        ui.label("Max Messages:");
                        ui.add(egui::Slider::new(&mut self.vault.imap.max_messages, 25..=1000));
                        ui.end_row();
                    });
                ui.add_space(6.0);
                if ui
                    .add_enabled(
                        !self.busy,
                        accent_button("Scan Inbox for Forgotten Accounts", &p),
                    )
                    .clicked()
                {
                    let (job_id, _cancel) = self.begin_job("Read-Only IMAP Scan");
                    let catalog = self.catalog.clone();
                    let cfg = self.vault.imap.clone();
                    let tx = self.tx.clone();
                    let ctx_c = ui.ctx().clone();
                    self.push_log("Connecting read-only to IMAP inbox...");
                    let handle = self.rt.spawn(async move {
                        let mut guard = WorkerGuard::new(tx.clone(), Some(ctx_c.clone()), job_id);
                        let res = scan_imap_signups(&catalog, &cfg)
                            .await
                            .map_err(|e| e.to_string());
                        guard.disarm();
                        let _ = tx.send(WorkerMsg::ImapScanDone(job_id, res));
                        ctx_c.request_repaint();
                    });
                    self.active_job_handle = Some(handle);
                }
            });

            ui.add_space(10.0);

            card_frame(&p).show(ui, |ui| {
                ui.label(
                    egui::RichText::new("Personal Data Archive & Browser Export Explorer")
                        .size(15.0)
                        .strong(),
                );
                ui.label(
                    egui::RichText::new(
                        "Inspect Meta, Google Takeout, Discord, LinkedIn exports, or Browser Saved Passwords CSV locally (passwords are discarded immediately).",
                    )
                    .size(12.0)
                    .color(p.text_muted),
                );
                ui.add_space(6.0);
                ui.horizontal_wrapped(|ui| {
                    if ui
                        .add_enabled(!self.busy, accent_button("Import Browser Passwords CSV", &p))
                        .clicked()
                        && let Some(path) = rfd::FileDialog::new()
                            .add_filter("CSV", &["csv"])
                            .pick_file()
                    {
                        let (job_id, _cancel) = self.begin_job("Importing Passwords CSV");
                        let catalog = self.catalog.clone();
                        let tx = self.tx.clone();
                        let ctx_c = ui.ctx().clone();
                        self.push_log(format!("Importing browser CSV: {}", path.display()));
                        let handle = self.rt.spawn_blocking(move || {
                            let mut guard =
                                WorkerGuard::new(tx.clone(), Some(ctx_c.clone()), job_id);
                            let res = import_browser_passwords_csv(&path, &catalog)
                                .map_err(|e| e.to_string());
                            guard.disarm();
                            let _ = tx.send(WorkerMsg::CsvImportDone(job_id, res));
                            ctx_c.request_repaint();
                        });
                        self.active_job_handle = Some(handle);
                    }
                    if ui
                        .add_enabled(!self.busy, egui::Button::new("Connect Export Folder"))
                        .clicked()
                        && let Some(dir) = rfd::FileDialog::new().pick_folder()
                    {
                        self.launch_archive_inspect(ui.ctx(), dir);
                    }
                    if ui
                        .add_enabled(!self.busy, egui::Button::new("Connect Single JSON / CSV"))
                        .clicked()
                        && let Some(file) = rfd::FileDialog::new()
                            .add_filter("Data", &["json", "csv"])
                            .pick_file()
                    {
                        self.launch_archive_inspect(ui.ctx(), file);
                    }
                });

                if !self.vault.archives.is_empty() {
                    ui.add_space(10.0);
                    ui.separator();
                    ui.add_space(6.0);
                    let mut remove_arch = None;
                    ui.horizontal_wrapped(|ui| {
                        for (i, a) in self.vault.archives.iter().enumerate() {
                            if ui
                                .selectable_label(
                                    self.selected_archive_idx == i,
                                    format!("{} ({})", a.source_name, a.total_items),
                                )
                                .clicked()
                            {
                                self.selected_archive_idx = i;
                            }
                        }
                        if ui.small_button("Remove Selected").clicked() {
                            remove_arch = Some(self.selected_archive_idx);
                        }
                    });
                    if let Some(idx) = remove_arch {
                        self.pending_confirm = Some(PendingConfirm::RemoveArchive(idx));
                    }

                    if let Some(arch) = self.vault.archives.get(self.selected_archive_idx) {
                        ui.add_space(6.0);
                        ui.horizontal(|ui| {
                            ui.add(
                                egui::TextEdit::singleline(&mut self.archive_filter)
                                    .hint_text("Filter archive records...")
                                    .desired_width(260.0),
                            );
                            ui.label(
                                egui::RichText::new(format!("Imported {}", arch.imported_at))
                                    .size(11.5)
                                    .color(p.text_muted),
                            );
                        });
                        ui.add_space(4.0);
                        ui.horizontal_wrapped(|ui| {
                            for (cat, cnt) in arch.category_counts.iter().take(12) {
                                pill(ui, &format!("{cat}: {cnt}"), p.info);
                            }
                        });
                        ui.add_space(6.0);
                        let fq = self.archive_filter.to_lowercase();
                        egui::ScrollArea::vertical()
                            .id_salt("archive_rows_scroll")
                            .max_height(260.0)
                            .show(ui, |ui| {
                                for row in &arch.sample_rows {
                                    if !fq.is_empty()
                                        && !row.category.to_lowercase().contains(&fq)
                                        && !row.title.to_lowercase().contains(&fq)
                                        && !row.detail.to_lowercase().contains(&fq)
                                    {
                                        continue;
                                    }
                                    subcard_frame(&p).show(ui, |ui| {
                                        ui.set_width(ui.available_width());
                                        ui.horizontal_wrapped(|ui| {
                                            pill(ui, &row.category, p.accent);
                                            ui.label(egui::RichText::new(&row.title).strong());
                                        });
                                        if !row.detail.is_empty() {
                                            ui.label(
                                                egui::RichText::new(&row.detail)
                                                    .size(11.5)
                                                    .color(p.text_muted),
                                            );
                                        }
                                    });
                                    ui.add_space(3.0);
                                }
                            });
                    }
                }
            });
        });
    }

    fn launch_archive_inspect(&mut self, ctx: &egui::Context, path: PathBuf) {
        if self.busy {
            return;
        }
        let (job_id, cancel) = self.begin_job("Inspecting Data Archive");
        let tx = self.tx.clone();
        let ctx_c = ctx.clone();
        self.push_log(format!("Inspecting archive: {}", path.display()));
        let handle = self.rt.spawn_blocking(move || {
            let mut guard = WorkerGuard::new(tx.clone(), Some(ctx_c.clone()), job_id);
            let res = inspect_data_archive_with_progress(&path, &cancel, |done, total| {
                let _ = tx.send(WorkerMsg::ScanProgress(job_id, done, total));
                ctx_c.request_repaint();
            })
            .map_err(|e| e.to_string());
            guard.disarm();
            let _ = tx.send(WorkerMsg::ArchiveInspectDone(job_id, res));
            ctx_c.request_repaint();
        });
        self.active_job_handle = Some(handle);
    }

    fn draw_brokers(&mut self, ui: &mut egui::Ui) {
        let p = self.palette;
        section_header(
            ui,
            &p,
            "Data Broker Erasure Center",
            "Filter 1,340+ data brokers, generate GDPR/CCPA/DPDP erasure emails, dispatch single or batch SMTP, track deadlines, and escalate.",
        );

        let mut pending_open: Option<(String, bool)> = None;

        if let Some(auth) = self.catalog.find_authority_for_location(
            &self.vault.identity.country,
            &self.vault.identity.state_region,
        ) {
            subcard_frame(&p).show(ui, |ui| {
                ui.set_width(ui.available_width());
                ui.horizontal_wrapped(|ui| {
                    pill(ui, &auth.acronym, p.accent);
                    ui.label(
                        egui::RichText::new(format!(
                            "Regulator for {}: {} ({})",
                            auth.country, auth.authority, auth.law
                        ))
                        .strong(),
                    );
                    if !auth.website.is_empty() && ui.small_button("Open Regulator").clicked() {
                        pending_open = Some((auth.website.clone(), false));
                    }
                });
            });
            ui.add_space(6.0);
        }

        let mut smtp_changed = false;
        card_frame(&p).show(ui, |ui| {
            egui::CollapsingHeader::new("SMTP Settings (for Direct & Batch Erasure Emails)").show(
                ui,
                |ui| {
                    ui.horizontal_wrapped(|ui| {
                        ui.label(egui::RichText::new("Presets:").size(11.5).color(p.text_muted));
                        for (name, host, port) in [
                            ("Gmail (587)", "smtp.gmail.com", 587u16),
                            ("Gmail (465 TLS)", "smtp.gmail.com", 465u16),
                            ("Outlook", "smtp.office365.com", 587u16),
                            ("Fastmail", "smtp.fastmail.com", 587u16),
                        ] {
                            if ui.small_button(name).clicked() {
                                self.vault.smtp.host = host.to_string();
                                self.vault.smtp.port = port;
                                smtp_changed = true;
                            }
                        }
                    });
                    egui::Grid::new("smtp_grid")
                        .num_columns(2)
                        .spacing([12.0, 6.0])
                        .show(ui, |ui| {
                            ui.label("SMTP Host:");
                            smtp_changed |=
                                ui.text_edit_singleline(&mut self.vault.smtp.host).changed();
                            ui.end_row();
                            ui.label("Port (587 STARTTLS / 465 TLS):");
                            smtp_changed |= ui
                                .add(egui::DragValue::new(&mut self.vault.smtp.port))
                                .changed();
                            ui.end_row();
                            ui.label("Username:");
                            smtp_changed |=
                                ui.text_edit_singleline(&mut self.vault.smtp.username).changed();
                            ui.end_row();
                            ui.label("From Email (optional):");
                            smtp_changed |= ui
                                .add(
                                    egui::TextEdit::singleline(&mut self.vault.smtp.from_email)
                                        .hint_text("Defaults to Username or primary identity email"),
                                )
                                .changed();
                            ui.end_row();
                            ui.label("From Display Name:");
                            smtp_changed |= ui
                                .add(
                                    egui::TextEdit::singleline(&mut self.vault.smtp.from_name)
                                        .hint_text("Optional sender name"),
                                )
                                .changed();
                            ui.end_row();
                            ui.label("App Password:");
                            smtp_changed |= ui
                                .add(
                                    egui::TextEdit::singleline(&mut self.vault.smtp.password)
                                        .password(true),
                                )
                                .changed();
                            ui.end_row();
                        });
                },
            );

            ui.add_space(4.0);
            ui.horizontal_wrapped(|ui| {
                ui.add(
                    egui::TextEdit::singleline(&mut self.broker_search)
                        .hint_text("Search broker name, category, or email...")
                        .desired_width(230.0),
                );
                ui.checkbox(&mut self.broker_email_only, "Email-capable only");
                ui.checkbox(&mut self.broker_overdue_only, "Overdue only");
                egui::ComboBox::from_id_salt("broker_status_filter")
                    .selected_text(
                        self.broker_status_filter
                            .as_ref()
                            .map(|s| s.label())
                            .unwrap_or("All Status"),
                    )
                    .show_ui(ui, |ui| {
                        ui.selectable_value(&mut self.broker_status_filter, None, "All Status");
                        for s in BrokerStatus::all() {
                            ui.selectable_value(
                                &mut self.broker_status_filter,
                                Some(s.clone()),
                                s.label(),
                            );
                        }
                    });
                for r in ["all", "global", "us", "eu", "uk", "in", "ca", "au"] {
                    ui.selectable_value(&mut self.broker_region, r.to_string(), r.to_uppercase());
                }
            });
        });
        if smtp_changed {
            self.schedule_save();
        }

        self.cache.ensure_brokers_filtered(
            &self.catalog,
            &self.vault,
            self.vault_version,
            &self.broker_search,
            &self.broker_region,
            self.broker_email_only,
            &self.broker_status_filter,
            self.broker_overdue_only,
        );
        let filtered_len = self.cache.broker_filtered.len();
        let catalog_total = self.catalog.brokers().len();

        ui.add_space(6.0);
        ui.horizontal_wrapped(|ui| {
            ui.label(
                egui::RichText::new(format!(
                    "Displaying {} matching brokers (catalog total: {})",
                    filtered_len, catalog_total
                ))
                .size(12.0)
                .color(p.text_muted),
            );
            ui.separator();
            if ui
                .small_button(format!("Select Visible (cap {})", self.batch_smtp_cap))
                .clicked()
            {
                let brokers = self.catalog.brokers();
                let mut added = 0usize;
                for &b_idx in &self.cache.broker_filtered {
                    if self.selected_broker_ids.len() >= self.batch_smtp_cap {
                        break;
                    }
                    let b = &brokers[b_idx];
                    if !b.email.trim().is_empty() && self.selected_broker_ids.insert(b.id.clone()) {
                        added += 1;
                    }
                }
                if added > 0 {
                    self.set_toast(
                        format!(
                            "Selected {} email-capable broker(s) ({} total selected).",
                            added,
                            self.selected_broker_ids.len()
                        ),
                        false,
                    );
                }
            }
            if !self.selected_broker_ids.is_empty() && ui.small_button("Clear Selection").clicked()
            {
                self.selected_broker_ids.clear();
            }
            ui.label(egui::RichText::new("Delay(s):").size(11.0).color(p.text_muted));
            ui.add(egui::DragValue::new(&mut self.batch_smtp_delay_secs).range(3..=10));
            ui.label(egui::RichText::new("Cap:").size(11.0).color(p.text_muted));
            egui::ComboBox::from_id_salt("batch_cap_combo")
                .width(56.0)
                .selected_text(self.batch_smtp_cap.to_string())
                .show_ui(ui, |ui| {
                    ui.selectable_value(&mut self.batch_smtp_cap, 25, "25");
                    ui.selectable_value(&mut self.batch_smtp_cap, 50, "50");
                });
            let sel_count = self.selected_broker_ids.len();
            if ui
                .add_enabled(
                    !self.busy && sel_count > 0,
                    accent_button(&format!("Queue Batch SMTP ({sel_count})"), &p),
                )
                .clicked()
            {
                let mut indices = Vec::new();
                for bid in &self.selected_broker_ids {
                    if let Some(&idx) = self.cache.broker_id_to_idx.get(bid) {
                        indices.push(idx);
                    }
                }
                indices.sort_unstable();
                indices.truncate(self.batch_smtp_cap);
                if !indices.is_empty() {
                    self.pending_confirm = Some(PendingConfirm::BatchSmtp {
                        indices,
                        delay_secs: self.batch_smtp_delay_secs,
                    });
                }
            }
        });
        ui.add_space(4.0);

        let mut broker_status_changed = false;
        let mut broker_notes_changed = false;
        let mut send_smtp_broker_idx: Option<usize> = None;
        let mut selected_broker_update: Option<String> = None;
        let mut escalation_broker_update: Option<String> = None;

        {
            let filtered_indices = &self.cache.broker_filtered;
            let brokers = self.catalog.brokers();
            let vault = &mut self.vault;
            let selected_ids = &mut self.selected_broker_ids;
            let busy = self.busy;
            let today = Utc::now().date_naive();
            let sender_email = resolve_sender_email(&vault.smtp, &vault.identity).to_string();

            egui::ScrollArea::vertical()
                .id_salt("brokers_scroll")
                .max_height(340.0)
                .auto_shrink([false, false])
                .show_rows(
                    ui,
                    BROKER_ROW_HEIGHT,
                    filtered_indices.len(),
                    |ui, row_range| {
                        for row_idx in row_range {
                            let b_idx = filtered_indices[row_idx];
                            let b = &brokers[b_idx];
                            let rec_clone = vault.broker_records.get(&b.id).cloned();
                            let st = rec_clone
                                .as_ref()
                                .map(|r| r.status.clone())
                                .unwrap_or(BrokerStatus::NotSent);
                            let overdue = rec_clone
                                .as_ref()
                                .and_then(|r| broker_overdue_days(b, r, today));

                            ui.allocate_ui_with_layout(
                                egui::vec2(ui.available_width(), BROKER_ROW_HEIGHT - 4.0),
                                egui::Layout::top_down(egui::Align::LEFT),
                                |ui| {
                                    card_frame(&p).show(ui, |ui| {
                                        ui.set_width(ui.available_width());
                                        ui.horizontal_wrapped(|ui| {
                                            if !b.email.trim().is_empty() {
                                                let mut checked = selected_ids.contains(&b.id);
                                                if ui.checkbox(&mut checked, "").changed() {
                                                    if checked {
                                                        selected_ids.insert(b.id.clone());
                                                    } else {
                                                        selected_ids.remove(&b.id);
                                                    }
                                                }
                                            }
                                            ui.label(
                                                egui::RichText::new(&b.name).size(14.0).strong(),
                                            );
                                            pill(ui, &b.region.to_uppercase(), p.info);
                                            if !b.category.is_empty() {
                                                pill(ui, &b.category, p.text_muted);
                                            }
                                            if let Some(days) = overdue {
                                                pill(ui, &format!("Overdue {days}d"), p.danger);
                                            }
                                            if !b.email.is_empty() {
                                                ui.label(
                                                    egui::RichText::new(&b.email)
                                                        .monospace()
                                                        .size(11.5)
                                                        .color(p.accent),
                                                );
                                            }

                                            ui.with_layout(
                                                egui::Layout::right_to_left(egui::Align::Center),
                                                |ui| {
                                                    let mut new_st = st.clone();
                                                    egui::ComboBox::from_id_salt(format!(
                                                        "bst_{}",
                                                        b.id
                                                    ))
                                                    .width(110.0)
                                                    .selected_text(new_st.label())
                                                    .show_ui(ui, |ui| {
                                                        for opt in BrokerStatus::all() {
                                                            ui.selectable_value(
                                                                &mut new_st,
                                                                opt.clone(),
                                                                opt.label(),
                                                            );
                                                        }
                                                    });
                                                    if new_st != st {
                                                        let preserved_notes = rec_clone
                                                            .as_ref()
                                                            .map(|r| r.notes.clone())
                                                            .unwrap_or_default();
                                                        vault.broker_records.insert(
                                                            b.id.clone(),
                                                            BrokerRecord {
                                                                broker_id: b.id.clone(),
                                                                status: new_st,
                                                                updated_at: Utc::now()
                                                                    .format("%Y-%m-%d")
                                                                    .to_string(),
                                                                notes: preserved_notes,
                                                            },
                                                        );
                                                        broker_status_changed = true;
                                                    }
                                                },
                                            );
                                        });

                                        ui.add_space(3.0);
                                        ui.horizontal_wrapped(|ui| {
                                            if !b.email.is_empty() {
                                                if ui
                                                    .add_enabled(
                                                        !busy,
                                                        accent_button("Send via SMTP", &p),
                                                    )
                                                    .clicked()
                                                {
                                                    send_smtp_broker_idx = Some(b_idx);
                                                }
                                                if ui.small_button("Open Mail App").clicked()
                                                    && let Some(mailto) = build_mailto_url(
                                                        b,
                                                        &vault.identity,
                                                        &sender_email,
                                                    )
                                                {
                                                    pending_open = Some((mailto, true));
                                                }
                                            }
                                            if !b.opt_out_url.is_empty()
                                                && ui.small_button("Opt-Out Form").clicked()
                                            {
                                                pending_open =
                                                    Some((b.opt_out_url.clone(), false));
                                            }
                                            if ui.small_button("Preview Template").clicked() {
                                                selected_broker_update = Some(b.id.clone());
                                            }
                                            if overdue.is_some()
                                                && ui
                                                    .add(danger_button("Escalate", &p).small())
                                                    .clicked()
                                            {
                                                escalation_broker_update = Some(b.id.clone());
                                            }
                                            if let Some(ref r) = rec_clone
                                                && !r.updated_at.is_empty()
                                            {
                                                ui.label(
                                                    egui::RichText::new(format!(
                                                        "Updated {}",
                                                        r.updated_at
                                                    ))
                                                    .size(11.0)
                                                    .color(p.text_muted),
                                                );
                                            }
                                        });

                                        ui.add_space(2.0);
                                        let mut notes_buf = rec_clone
                                            .as_ref()
                                            .map(|r| r.notes.clone())
                                            .unwrap_or_default();
                                        let notes_resp = ui.add(
                                            egui::TextEdit::singleline(&mut notes_buf)
                                                .hint_text("Ticket #, confirmation notes...")
                                                .desired_width(ui.available_width()),
                                        );
                                        if notes_resp.changed() {
                                            let entry = vault
                                                .broker_records
                                                .entry(b.id.clone())
                                                .or_insert_with(|| BrokerRecord {
                                                    broker_id: b.id.clone(),
                                                    status: BrokerStatus::NotSent,
                                                    updated_at: Utc::now()
                                                        .format("%Y-%m-%d")
                                                        .to_string(),
                                                    notes: String::new(),
                                                });
                                            entry.notes = notes_buf;
                                            broker_notes_changed = true;
                                        }
                                    });
                                },
                            );
                            ui.add_space(4.0);
                        }
                    },
                );
        }

        if let Some(bid) = selected_broker_update {
            self.selected_broker_id = Some(bid);
            self.escalation_broker_id = None;
        }
        if let Some(bid) = escalation_broker_update {
            self.escalation_broker_id = Some(bid);
        }
        if broker_status_changed {
            self.bump_vault();
            self.schedule_save();
        } else if broker_notes_changed {
            self.schedule_save();
        }
        if let Some(b_idx) = send_smtp_broker_idx {
            self.pending_confirm = Some(PendingConfirm::SendSmtp(b_idx));
        }
        if let Some((url, allow_mailto)) = pending_open {
            self.open_external_url(&url, allow_mailto);
        }

        let mut copied_body = false;
        let mut escalation_open: Option<String> = None;
        if let Some(ref esc_bid) = self.escalation_broker_id.clone()
            && let Some(&idx) = self.cache.broker_id_to_idx.get(esc_bid)
        {
            let broker = &self.catalog.brokers()[idx];
            let rec = self
                .vault
                .broker_records
                .get(esc_bid)
                .cloned()
                .unwrap_or(BrokerRecord {
                    broker_id: esc_bid.clone(),
                    status: BrokerStatus::Emailed,
                    updated_at: String::new(),
                    notes: String::new(),
                });
            let auth = self.catalog.find_authority_for_location(
                &self.vault.identity.country,
                &self.vault.identity.state_region,
            );
            let sender = resolve_sender_email(&self.vault.smtp, &self.vault.identity);
            let (subj, body) = build_escalation_email(broker, &rec, &self.vault.identity, auth, sender);
            ui.add_space(8.0);
            card_frame(&p).show(ui, |ui| {
                ui.horizontal(|ui| {
                    pill(ui, "ESCALATION", p.danger);
                    ui.label(egui::RichText::new(&subj).strong().color(p.danger));
                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                        if ui.small_button("Close").clicked() {
                            self.escalation_broker_id = None;
                        }
                        if ui.small_button("Copy Escalation").clicked() {
                            ui.ctx().copy_text(body.clone());
                            copied_body = true;
                        }
                        if !broker.email.trim().is_empty()
                            && ui.small_button("Open Mail App").clicked()
                            && let Some(mailto) = build_escalation_mailto(
                                broker,
                                &rec,
                                &self.vault.identity,
                                auth,
                                sender,
                            )
                        {
                            escalation_open = Some(mailto);
                        }
                    });
                });
                ui.add_space(4.0);
                egui::ScrollArea::vertical()
                    .id_salt("broker_escalation_scroll")
                    .max_height(140.0)
                    .show(ui, |ui| {
                        ui.monospace(&body);
                    });
            });
        } else if let Some((subj, body)) = self.cache.ensure_erasure_preview(
            &self.catalog,
            self.selected_broker_id.as_deref(),
            &self.vault,
            self.identity_version,
        ) {
            ui.add_space(8.0);
            card_frame(&p).show(ui, |ui| {
                ui.horizontal(|ui| {
                    ui.label(
                        egui::RichText::new(format!("Erasure Template — {subj}"))
                            .strong()
                            .color(p.accent),
                    );
                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                        if ui.small_button("Copy Body").clicked() {
                            ui.ctx().copy_text(body.clone());
                            copied_body = true;
                        }
                    });
                });
                ui.add_space(4.0);
                egui::ScrollArea::vertical()
                    .id_salt("broker_preview_scroll")
                    .max_height(140.0)
                    .show(ui, |ui| {
                        ui.monospace(body);
                    });
            });
        }
        if let Some(mailto) = escalation_open {
            self.open_external_url(&mailto, true);
        }
        if copied_body {
            self.set_toast("Copied email template body to clipboard.", false);
        }
    }

    fn draw_dorks(&mut self, ui: &mut egui::Ui) {
        let p = self.palette;
        section_header(
            ui,
            &p,
            "Personal Exposure Dorks & Search De-Indexing",
            "Run targeted Google/DuckDuckGo self-audits for leaked documents, pastes, location mentions, and phone formats.",
        );

        let mut pending_open: Option<String> = None;
        let mut copied_query = false;

        {
            let dorks = self.cache.ensure_dorks(&self.vault, self.identity_version);
            egui::ScrollArea::vertical()
                .id_salt("dorks_scroll")
                .max_height(330.0)
                .show(ui, |ui| {
                    if dorks.is_empty() {
                        card_frame(&p).show(ui, |ui| {
                            ui.label(
                                egui::RichText::new(
                                    "Add a name, email, username, or phone number in Identity & Scan to generate self-audit dorks.",
                                )
                                .color(p.text_muted),
                            );
                        });
                    }
                    for d in dorks {
                        card_frame(&p).show(ui, |ui| {
                            ui.horizontal_wrapped(|ui| {
                                pill(ui, &d.category, p.accent);
                                ui.label(egui::RichText::new(&d.label).strong());
                                ui.with_layout(
                                    egui::Layout::right_to_left(egui::Align::Center),
                                    |ui| {
                                        if ui.small_button("Copy Query").clicked() {
                                            ui.ctx().copy_text(d.query.clone());
                                            copied_query = true;
                                        }
                                        if ui.small_button("DuckDuckGo").clicked() {
                                            pending_open = Some(d.ddg_url.clone());
                                        }
                                        if ui.small_button("Google").clicked() {
                                            pending_open = Some(d.google_url.clone());
                                        }
                                    },
                                );
                            });
                            ui.add_space(3.0);
                            ui.label(
                                egui::RichText::new(&d.query)
                                    .monospace()
                                    .size(11.5)
                                    .color(p.text_muted),
                            );
                        });
                        ui.add_space(4.0);
                    }
                });
        }

        ui.add_space(10.0);
        ui.label(
            egui::RichText::new("Official Search Engine Removal & Cache Purge")
                .size(15.0)
                .strong(),
        );
        ui.add_space(4.0);
        ui.columns(2, |cols| {
            for (idx, (title, desc, url)) in search_removal_tools().into_iter().enumerate() {
                let col = &mut cols[idx % 2];
                card_frame(&p).show(col, |ui| {
                    ui.set_width(ui.available_width());
                    ui.label(egui::RichText::new(title).strong());
                    ui.label(egui::RichText::new(desc).size(11.5).color(p.text_muted));
                    ui.add_space(4.0);
                    if ui.small_button("Open Removal Form").clicked() {
                        pending_open = Some(url.to_string());
                    }
                });
                col.add_space(6.0);
            }
        });

        if copied_query {
            self.set_toast("Copied search query to clipboard.", false);
        }
        if let Some(url) = pending_open {
            self.open_external_url(&url, false);
        }
    }

    fn draw_reports(&mut self, ui: &mut egui::Ui) {
        let p = self.palette;
        section_header(
            ui,
            &p,
            "AI Privacy Report & Multi-Format Export",
            "Generate an offline risk plan or connect local Ollama / OpenAI-compatible models, then export Markdown, HTML, JSON, or CSV.",
        );

        card_frame(&p).show(ui, |ui| {
            egui::CollapsingHeader::new(
                "Optional BYO AI Settings (Local Ollama, LM Studio, or OpenAI-Compatible)",
            )
            .show(ui, |ui| {
                ui.horizontal_wrapped(|ui| {
                    ui.label(egui::RichText::new("Presets:").size(11.5).color(p.text_muted));
                    for (label, ep, model) in [
                        (
                            "Ollama Local",
                            "http://localhost:11434/v1/chat/completions",
                            "llama3.2",
                        ),
                        (
                            "LM Studio",
                            "http://localhost:1234/v1/chat/completions",
                            "local-model",
                        ),
                        (
                            "OpenAI",
                            "https://api.openai.com/v1/chat/completions",
                            "gpt-4o-mini",
                        ),
                        (
                            "OpenRouter",
                            "https://openrouter.ai/api/v1/chat/completions",
                            "openai/gpt-4o-mini",
                        ),
                    ] {
                        if ui.small_button(label).clicked() {
                            self.vault.ai.endpoint = ep.to_string();
                            self.vault.ai.model = model.to_string();
                            self.schedule_save();
                        }
                    }
                });
                ui.add_space(4.0);
                let mut ai_changed = false;
                egui::Grid::new("ai_grid")
                    .num_columns(2)
                    .spacing([12.0, 6.0])
                    .show(ui, |ui| {
                        ui.label("Chat Completions Endpoint:");
                        ai_changed |= ui.text_edit_singleline(&mut self.vault.ai.endpoint).changed();
                        ui.end_row();
                        ui.label("Model:");
                        ai_changed |= ui.text_edit_singleline(&mut self.vault.ai.model).changed();
                        ui.end_row();
                        ui.label("API Key (optional for local):");
                        ai_changed |= ui
                            .add(
                                egui::TextEdit::singleline(&mut self.vault.ai.api_key)
                                    .password(true),
                            )
                            .changed();
                        ui.end_row();
                    });
                if ai_changed {
                    self.schedule_save();
                }
            });

            ui.add_space(6.0);
            ui.horizontal_wrapped(|ui| {
                if ui.add(accent_button("Generate Offline Plan", &p)).clicked() {
                    self.vault.ai_narrative = generate_offline_ai_summary(&self.vault);
                    self.cache.narrative_dirty_since = None;
                    self.bump_narrative();
                    self.schedule_save();
                    self.set_toast("Generated offline privacy action plan.", false);
                }
                if ui
                    .add_enabled(!self.busy, egui::Button::new("Generate with BYO AI"))
                    .clicked()
                {
                    let (job_id, _cancel) = self.begin_job("Generating AI Report");
                    let vault_c = self.vault.clone();
                    let ai_c = self.vault.ai.clone();
                    let tx = self.tx.clone();
                    let ctx_c = ui.ctx().clone();
                    self.push_log("Generating AI narrative...");
                    let handle = self.rt.spawn(async move {
                        let mut guard = WorkerGuard::new(tx.clone(), Some(ctx_c.clone()), job_id);
                        let res = generate_byo_ai_narrative(&vault_c, &ai_c)
                            .await
                            .map_err(|e| e.to_string());
                        guard.disarm();
                        let _ = tx.send(WorkerMsg::AiDone(job_id, res));
                        ctx_c.request_repaint();
                    });
                    self.active_job_handle = Some(handle);
                }
                if ui.button("Export Markdown (.md)").clicked()
                    && let Some(path) = rfd::FileDialog::new()
                        .set_file_name("FxckPrivicy_Guard_Report.md")
                        .save_file()
                {
                    let content = render_markdown_report(&self.vault);
                    match write_private_atomic(&path, content.as_bytes()) {
                        Ok(()) => {
                            let msg = format!("Exported Markdown to {}", path.display());
                            self.push_log(&msg);
                            self.set_toast(msg, false);
                        }
                        Err(e) => {
                            let msg = format!("Markdown export failed: {e}");
                            self.push_log(&msg);
                            self.set_toast(msg, true);
                        }
                    }
                }
                if ui.button("Export HTML (.html)").clicked()
                    && let Some(path) = rfd::FileDialog::new()
                        .set_file_name("FxckPrivicy_Guard_Report.html")
                        .save_file()
                {
                    let content = render_html_report(&self.vault);
                    match write_private_atomic(&path, content.as_bytes()) {
                        Ok(()) => {
                            let msg = format!("Exported HTML to {}", path.display());
                            self.push_log(&msg);
                            self.set_toast(msg, false);
                        }
                        Err(e) => {
                            let msg = format!("HTML export failed: {e}");
                            self.push_log(&msg);
                            self.set_toast(msg, true);
                        }
                    }
                }
                if ui.button("Export JSON (.json)").clicked()
                    && let Some(path) = rfd::FileDialog::new()
                        .set_file_name("FxckPrivicy_Guard_Report.json")
                        .save_file()
                {
                    let content = render_json_report(&self.vault);
                    match write_private_atomic(&path, content.as_bytes()) {
                        Ok(()) => {
                            let msg = format!("Exported JSON to {}", path.display());
                            self.push_log(&msg);
                            self.set_toast(msg, false);
                        }
                        Err(e) => {
                            let msg = format!("JSON export failed: {e}");
                            self.push_log(&msg);
                            self.set_toast(msg, true);
                        }
                    }
                }
                if ui.button("Copy Report").clicked() {
                    let content = match self.report_preview {
                        ReportPreviewMode::Markdown => render_markdown_report(&self.vault),
                        ReportPreviewMode::Json => render_json_report(&self.vault),
                    };
                    ui.ctx().copy_text(content);
                    self.set_toast("Copied report to clipboard.", false);
                }
            });
        });

        ui.add_space(8.0);
        egui::ScrollArea::vertical()
            .id_salt("report_scroll")
            .show(ui, |ui| {
                card_frame(&p).show(ui, |ui| {
                    ui.label(egui::RichText::new("Action Plan Narrative (Editable)").strong());
                    ui.add_space(4.0);
                    if ui
                        .add(
                            egui::TextEdit::multiline(&mut self.vault.ai_narrative)
                                .desired_width(f32::INFINITY)
                                .desired_rows(10),
                        )
                        .changed()
                    {
                        self.bump_narrative();
                        self.cache.mark_narrative_typing(Instant::now());
                        self.schedule_save();
                    }
                });

                ui.add_space(8.0);
                card_frame(&p).show(ui, |ui| {
                    ui.horizontal(|ui| {
                        ui.label(egui::RichText::new("Live Report Preview").strong());
                        ui.selectable_value(
                            &mut self.report_preview,
                            ReportPreviewMode::Markdown,
                            "Markdown",
                        );
                        ui.selectable_value(
                            &mut self.report_preview,
                            ReportPreviewMode::Json,
                            "JSON (AI-Ready)",
                        );
                    });
                    ui.add_space(4.0);
                    let (preview, repaint_after) = self.cache.ensure_report_preview(
                        &self.vault,
                        self.vault_version,
                        self.narrative_version,
                        self.report_preview,
                        Instant::now(),
                    );
                    if let Some(delay) = repaint_after {
                        ui.ctx().request_repaint_after(delay);
                    }
                    ui.monospace(preview);
                });
            });
    }
}

impl eframe::App for GuardApp {
    fn ui(&mut self, ui: &mut egui::Ui, _frame: &mut eframe::Frame) {
        self.poll_worker();
        self.handle_shortcuts(ui.ctx());
        self.maybe_flush_debounced_save(ui.ctx());
        self.draw_confirm_modal(ui.ctx());
        self.draw_add_finding_modal(ui.ctx());

        let sidebar_frame = egui::Frame::new()
            .fill(self.palette.bg_sidebar)
            .stroke(egui::Stroke::new(1.0, self.palette.border))
            .inner_margin(egui::Margin::symmetric(12, 8));

        egui::Panel::left("fpg_sidebar")
            .frame(sidebar_frame)
            .resizable(false)
            .min_size(236.0)
            .show(ui, |ui| {
                self.draw_sidebar(ui);
            });

        let main_frame = egui::Frame::new()
            .fill(self.palette.bg_canvas)
            .inner_margin(egui::Margin::symmetric(18, 14));

        egui::CentralPanel::default()
            .frame(main_frame)
            .show(ui, |ui| {
                self.draw_corrupt_recovery_banner(ui);
                self.draw_toast(ui);
                match self.tab {
                    Tab::Dashboard => self.draw_dashboard(ui),
                    Tab::IdentityScan => self.draw_identity_scan(ui),
                    Tab::FootprintVault => self.draw_vault(ui),
                    Tab::DataExplorer => self.draw_data_explorer(ui),
                    Tab::DataBrokers => self.draw_brokers(ui),
                    Tab::DorksRemoval => self.draw_dorks(ui),
                    Tab::AiReport => self.draw_reports(ui),
                }
            });
    }

    fn on_exit(&mut self, _gl: Option<&eframe::glow::Context>) {
        if self.vault_dirty_since.is_some() || self.save_in_flight {
            let _ = save_vault(&self.vault_path, &self.vault);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_finding(id: &str, kind: FindingKind, platform: &str, difficulty: &str) -> Finding {
        Finding {
            id: id.into(),
            kind,
            identifier: "alice".into(),
            platform: platform.into(),
            domain: format!("{}.example", platform.to_lowercase()),
            url: format!("https://{}.example/alice", platform.to_lowercase()),
            sources: vec!["test".into()],
            metadata: String::new(),
            confidence: Confidence::High,
            is_nsfw: false,
            deletion_url: String::new(),
            export_url: String::new(),
            deactivate_url: String::new(),
            difficulty: difficulty.into(),
            deletion_notes: String::new(),
            decision: Decision::Pending,
            status: ItemStatus::Open,
            discovered_at: "2026-12-22".into(),
            last_seen_at: None,
            last_verified_at: None,
            verification_status: None,
        }
    }

    #[test]
    fn semantic_difficulty_rank_orders_properly() {
        let mut diffs = vec!["unknown", "impossible", "hard", "easy", "limited", "medium"];
        diffs.sort_by_key(|d| difficulty_rank(d));
        assert_eq!(
            diffs,
            vec!["easy", "medium", "hard", "limited", "impossible", "unknown"]
        );
    }

    #[test]
    fn worker_guard_notifies_on_panic_and_not_when_disarmed() {
        let (tx, rx) = mpsc::channel();
        let tx_panic = tx.clone();
        let handle = std::thread::spawn(move || {
            let _guard = WorkerGuard::new(tx_panic, None, 42);
            panic!("simulated worker panic");
        });
        assert!(handle.join().is_err());
        match rx.try_recv() {
            Ok(WorkerMsg::JobPanicked(42)) => {}
            other => panic!("expected JobPanicked(42), got {:?}", other.is_ok()),
        }

        // Disarmed guard should NOT send JobPanicked
        {
            let mut guard = WorkerGuard::new(tx, None, 43);
            guard.disarm();
        }
        assert!(rx.try_recv().is_err());
    }

    #[test]
    fn view_cache_computes_single_pass_counts_sorts_difficulty_and_invalidates() {
        let catalog = Catalog::load().expect("catalog");
        let mut cache = UiViewCache::new();
        let mut vault = PrivacyVault::default();
        vault
            .findings
            .push(sample_finding("1", FindingKind::Username, "Zeta", "hard"));
        vault
            .findings
            .push(sample_finding("2", FindingKind::Breach, "Alpha", "easy"));
        vault
            .findings
            .push(sample_finding("3", FindingKind::Email, "Beta", "unknown"));
        vault
            .findings
            .push(sample_finding("4", FindingKind::Username, "Gamma", "medium"));
        let mut fp = sample_finding("5", FindingKind::Username, "Fake", "easy");
        fp.confidence = Confidence::FalsePositive;
        vault.findings.push(fp);

        // Single-pass metrics & kind counts
        cache.ensure_vault_metrics(&vault, 1);
        assert_eq!(cache.valid_findings_total, 4);
        assert_eq!(cache.kind_counts[finding_kind_index(&FindingKind::Username)], 2);
        assert_eq!(cache.kind_counts[finding_kind_index(&FindingKind::Breach)], 1);
        assert_eq!(cache.kind_counts[finding_kind_index(&FindingKind::Email)], 1);
        assert_eq!(cache.risk_summary.open_total, 4);

        // Semantic difficulty sorting via precomputed keys
        let sorted = cache.ensure_vault_filtered(
            &vault,
            1,
            "",
            &None,
            &None,
            &None,
            &None,
            VaultSort::Difficulty,
            true,
            false,
            false,
            false,
            false,
        );
        let ordered_platforms: Vec<&str> = sorted
            .iter()
            .map(|&i| vault.findings[i].platform.as_str())
            .collect();
        assert_eq!(ordered_platforms, vec!["Alpha", "Gamma", "Zeta", "Beta"]);

        // Broker filtering returns all matching brokers without 150 cap
        let brokers_all = cache.ensure_brokers_filtered(
            &catalog,
            &vault,
            1,
            "",
            "all",
            false,
            &None,
            false,
        );
        assert_eq!(brokers_all.len(), catalog.brokers().len());
        assert!(brokers_all.len() > 150);

        // UK jurisdiction filter matches countries:["gb"]
        let brokers_uk = cache.ensure_brokers_filtered(
            &catalog,
            &vault,
            1,
            "",
            "uk",
            false,
            &None,
            false,
        );
        assert!(!brokers_uk.is_empty());

        let brokers_spokeo = cache.ensure_brokers_filtered(
            &catalog,
            &vault,
            1,
            "spokeo",
            "all",
            false,
            &None,
            false,
        );
        assert!(!brokers_spokeo.is_empty());
        assert!(brokers_spokeo
            .iter()
            .all(|&idx| catalog.brokers()[idx].name.to_lowercase().contains("spokeo")));

        // Report preview caching & narrative typing debounce
        let t0 = Instant::now();
        let (initial_md, wait0) =
            cache.ensure_report_preview(&vault, 1, 1, ReportPreviewMode::Markdown, t0);
        assert!(wait0.is_none());
        assert!(initial_md.contains("Alpha"));

        vault.ai_narrative = "Updated Plan".into();
        cache.mark_narrative_typing(t0);
        let (debounced_md, wait1) = cache.ensure_report_preview(
            &vault,
            1,
            2,
            ReportPreviewMode::Markdown,
            t0 + Duration::from_millis(50),
        );
        assert!(wait1.is_some());
        assert!(!debounced_md.contains("Updated Plan"));

        let (refreshed_md, wait2) = cache.ensure_report_preview(
            &vault,
            1,
            2,
            ReportPreviewMode::Markdown,
            t0 + Duration::from_millis(300),
        );
        assert!(wait2.is_none());
        assert!(refreshed_md.contains("Updated Plan"));
    }
}
